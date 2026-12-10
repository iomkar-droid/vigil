"""The audit pipeline: recon -> scan -> hunt -> triage -> verify -> PoC -> report.

Statuses: new -> candidate | triaged_reject -> likely | needs_validation | verified_reject
          -> confirmed (PoC reproduced in sandbox)
Everything is persisted, so a quota error mid-run only costs the call in flight.
"""
from __future__ import annotations
import re
import time
from pathlib import Path

from . import prompts, sandbox, poc, report
from .osv import osv_vulns
from .llm import (LLM, AllProvidersExhausted, BudgetExhausted, parse_json)
from .recon import recon, read_text, iter_source, read_deps
from .scanners import scan_text, enclosing_source, fingerprint, EXT_LANG, _snippet, is_example_path, _TEST_PATH
from .store import Store

PROFILES = {
    "quick":    dict(triage=30,    hunt_files=0,  hunt_chunks=0, hunt_passes=0, poc=False),
    "standard": dict(triage=120,   hunt_files=15, hunt_chunks=2, hunt_passes=2, poc=True),
    "deep":     dict(triage=10000, hunt_files=30, hunt_chunks=4, hunt_passes=3, poc=True),
}
# rules where "does attacker-controlled input reach it?" is the wrong question
NO_INPUT_RULES = ("SECRET-", "PY-WEAK-HASH", "JS-WEAK-HASH", "PY-TLS-VERIFY", "JS-TLS-OFF", "JS-CORS",
                  "PY-DEBUG", "PY-TEMPFILE", "JS-ERROR-LEAK")


# "it is a training app" is never a reason to dismiss a vulnerability
DEMO_RE = re.compile(r"(?i)intentionally vulnerable|deliberately vulnerable|vulnerable by design|training (?:application|app|purposes)|"
                     r"(?:educational|training|demonstration|demo|testing) purposes|\bCTF\b|capture[- ]the[- ]flag|"
                     r"intentional(?:ly)? (?:design|challenge|flaw)|"
                     r"\b(?:seed|fixture|demo|mock|sample|dummy)\b[^.]{0,30}\b(?:data|passwords?|credentials?|accounts?|users?)\b|"
                     r"not (?:real|actual|production)(?: production)? (?:secrets?|credentials?|passwords?)")
_SECURITY_LINE = re.compile(r"(?i)password|passwd|token|secret|auth|login|session|credential|signature|verify")
_CLIENT_PATH = re.compile(r"(?i)(^|/)(frontend|client|web|ui|public)/|\.(component\.ts|vue|jsx|tsx)$")


def mask_body(src: str) -> str:
    """Code shape with strings, numbers and signature names removed: equal shapes are the same code."""
    out = []
    for i, l in enumerate(src.splitlines()):
        l = re.sub(r"'[^'\n]*'|\"[^\"\n]*\"|`[^`\n]*`", "S", l)
        l = re.sub(r"\b\d+\b", "N", l)
        if i < 3 and re.search(r"=>|\bfunction\b|\bdef\b|\bclass\b", l):
            l = re.sub(r"\{[^{}]*\}", "{}", l)
            l = re.sub(r"[A-Za-z_$][\w$]*", "I", l)
        out.append(re.sub(r"\s+", " ", l).strip())
    return "\n".join(out)


_POS_WORDS = {"candidate", "vulnerable", "real", "true positive", "true_positive", "exploitable", "yes", "confirmed", "valid",
              "likely", "accept", "accepted", "keep", "true", "positive"}
_NEG_WORDS = {"reject", "rejected", "safe", "false positive", "false_positive", "not vulnerable", "not_vulnerable", "no",
              "invalid", "dismiss", "dismissed", "benign", "not exploitable", "false", "negative", "not_exploitable"}


def as_bool(x, default=True):
    """JSON booleans arrive as true/false, "true"/"false", "yes"/"no", 1/0 - and bool("false") is True in Python."""
    if isinstance(x, bool):
        return x
    if x is None:
        return default
    t = str(x).strip().lower()
    if t in ("true", "yes", "y", "1"):
        return True
    if t in ("false", "no", "n", "0"):
        return False
    return default


def verdict_is_candidate(v) -> bool:
    """Unknown wording counts as a candidate: a missed real bug is worse than one extra review."""
    t = str(v).strip().lower()
    if t in _NEG_WORDS:
        return False
    return True


def triage_ok(rule, d) -> bool:
    cand = verdict_is_candidate(d.get("verdict"))
    if rule.startswith(NO_INPUT_RULES):
        return cand                                     # models often say candidate + reachable=false here; trust the verdict
    return cand and as_bool(d.get("reachable_from_untrusted"), True)


SAFETY = re.compile(r"(?i)allow|valid|sanit|escape|check|verify|clean|safe|auth|permit|trust|filter|block|deny|normaliz|decode|cut|strip|whitelist|blacklist")
_CALL = re.compile(r"(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*\(")
_SKIP_NAMES = {"if", "for", "while", "switch", "catch", "function", "return", "require", "console", "log", "then", "map",
               "filter", "forEach", "push", "includes", "get", "set", "json", "send", "status", "next", "resolve", "join",
               "parse", "stringify", "Number", "String", "parseInt", "Boolean", "Error", "Date", "Math", "Object", "Array",
               "Promise", "import", "async", "await", "new", "typeof", "from", "all", "find", "findOne", "create", "update"}
_DEF_JS = [re.compile(r"^\s*(?:export\s+)?(?:default\s+)?(?:async\s+)?function\s*\*?\s*([A-Za-z_$][\w$]*)\s*\(", re.M),
           re.compile(r"^\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=\s*(?:async\s*)?"
                      r"(?:\([^)]*\)|[A-Za-z_$][\w$]*)\s*(?::[^=\n]+)?=>", re.M)]
_DEF_PY = re.compile(r"^\s*(?:async\s+)?def\s+(\w+)\s*\(", re.M)

HUNT_LANGS = {"py", "js", "ts", "go", "php", "java", "rb", "c", "cpp"}
_norm = lambda s: re.sub(r"\s+", " ", s).strip()


def locate_quote(lines, quote):
    q = _norm(quote)
    if len(q) < 6:
        return None
    for i, l in enumerate(lines):
        if q in _norm(l):
            return i + 1
    for i in range(len(lines)):
        if q in _norm(" ".join(lines[i:i + 3])):
            return i + 1
    return None


class Pipeline:
    def __init__(self, target: Path, out: Path, llm: LLM | None, profile="standard",
                 sandbox_pref="auto", log=print, osv=True, osv_post=None, include_examples=False):
        self.target, self.out = target.resolve(), out
        self.llm, self.profile, self.log = llm, profile, log
        self.deps = {}
        self._defs, self._rel = None, {}
        self.osv, self.osv_post = osv, osv_post
        self.include_examples = include_examples
        self.cfg = PROFILES[profile]
        self.store = Store(out / "vigil.db")
        if llm is not None and llm.store is None:
            llm.store = self.store
        if llm is not None and llm.on_wait is None:
            llm.on_wait = lambda m: log("  ~ " + m)
        self.sandbox = sandbox.detect(sandbox_pref)
        self.texts: dict[str, str] = {}
        self.stop_reason = None
        self.stats = {}

    # ------------------------------------------------------------ helpers
    def text(self, rel):
        if rel not in self.texts:
            self.texts[rel] = read_text(self.target / rel) or ""
        return self.texts[rel]

    def lang(self, rel):
        return EXT_LANG.get(Path(rel).suffix.lower())

    def dep_notes(self, lead):
        if not getattr(self, "deps", None):
            return []
        txt, ctx = self.text(lead["file"]), self.ctx(lead)
        alias = {m.group(1): m.group(2) for m in re.finditer(
            r"(?:var|let|const)\s+(\w+)\s*=\s*require\(\s*['\"]([^'\"]+)['\"]\s*\)", txt)}
        alias.update({m.group(1): m.group(1) for m in re.finditer(r"^\s*import\s+(\w+)", txt, re.M)})
        out = []
        for a, mod in alias.items():
            info = self.deps.get(mod)
            if not info or not re.search(rf"\b{re.escape(a)}\b", ctx):
                continue
            how = "" if info["exact"] else " (declared as a range, checked at its lowest version)"
            out.append(f"uses library {mod} {info['version']}{how}")
            if self.osv and info.get("known"):
                kw = {"post": self.osv_post} if self.osv_post else {}
                v = osv_vulns(mod, info["version"], info["eco"], store=self.store, **kw)
                if v:
                    out.append(f"KNOWN VULNERABILITIES in {mod} {info['version']} (OSV): " +
                               "; ".join(f"{x['id']}: {x['summary']}" for x in v))
        return out

    def defs(self):
        if self._defs is None:
            idx = {}
            for fi in self.rc.files:
                if fi.lang not in ("js", "ts", "py"):
                    continue
                t = self.text(fi.rel)
                for rx in (_DEF_JS if fi.lang in ("js", "ts") else [_DEF_PY]):
                    for m in rx.finditer(t):
                        idx.setdefault(m.group(1), []).append((fi.rel, t.count("\n", 0, m.start()) + 1))
            self._defs = idx
        return self._defs

    def related(self, lead):
        """Bodies of in-repo functions called near the flagged line (validators, sanitizers) + call sites for utility wrappers."""
        if lead["fp"] in self._rel:
            return self._rel[lead["fp"]]
        line_text, ctx = self.line_text(lead), self.ctx(lead)
        on_line = {m.group(1) for m in _CALL.finditer(line_text)}
        names = []
        for src in (line_text, ctx):
            for m in _CALL.finditer(src):
                n = m.group(1)
                if n not in _SKIP_NAMES and n in self.defs() and n not in names and (n in on_line or SAFETY.search(n)):
                    names.append(n)
        names.sort(key=lambda n: n not in on_line)
        out = []
        for n in names[:3]:
            cands = [d for d in self.defs()[n] if not (d[0] == lead["file"] and d[1] <= lead["line"] <= d[1] + 80)]
            if cands:
                rel, ln = sorted(cands, key=lambda d: d[0] == lead["file"])[0]
                body = enclosing_source(self.text(rel), self.lang(rel), ln)[:800]
                out.append(f"--- {rel}:{ln} ({n}) ---\n{body}")
        if lead["rule"].endswith("WEAK-HASH"):                      # a hash helper: show what it is used for
            m = re.search(r"(?:const|let|var|function|def)\s+([A-Za-z_$][\w$]*)", line_text)
            if m:
                sites = []
                for fi in self.rc.files:
                    if fi.lang in ("js", "ts", "py") and not re.search(r"(^|/)(tests?|spec)/|\.(test|spec)\.", fi.rel):
                        for i, l in enumerate(self.text(fi.rel).splitlines(), 1):
                            if re.search(rf"\b{re.escape(m.group(1))}\s*\(", l) and not (fi.rel == lead["file"] and i == lead["line"]):
                                sites.append(f"{fi.rel}:{i}: {l.strip()[:110]}")
                if sites:
                    sites.sort(key=lambda x: not _SECURITY_LINE.search(x))        # password/token/auth uses first
                    out.append(f"call sites of {m.group(1)}() (security-relevant first):\n" + "\n".join(sites[:6]))
        self._rel[lead["fp"]] = "\n".join(out) or "none"
        return self._rel[lead["fp"]]

    def notes(self, lead):
        return "; ".join(lead.get("notes", []) + self.dep_notes(lead)) or "none"

    def ctx(self, lead):
        return enclosing_source(self.text(lead["file"]), self.lang(lead["file"]), lead["line"])

    def line_text(self, lead):
        ls = self.text(lead["file"]).splitlines()
        return ls[lead["line"] - 1].strip() if 0 < lead["line"] <= len(ls) else ""

    def _llm_stage(self, name, fn):
        try:
            fn()
        except (BudgetExhausted, AllProvidersExhausted) as e:
            self.stop_reason = f"{name}: {e}"
            self.log(f"  ! stopped in {name}: {e} (state saved, re-run to resume)")
            return False
        except Exception as e:                                  # never lose the whole run to one unexpected error
            self.stop_reason = self.stop_reason or f"{name}: unexpected {type(e).__name__}: {e}"
            self.log(f"  ! unexpected error in {name}: {type(e).__name__}: {e} - state is saved, continuing with the next stage "
                     "and the report will still be written (please report this)")
        return True

    # ------------------------------------------------------------ stages
    def stage_recon(self):
        t0 = time.time()
        self.rc = recon(self.target)
        self.deps = read_deps(self.target)
        self.store.set_meta("recon", dict(loc=self.rc.loc, langs=self.rc.langs,
                                          files=len(self.rc.files), skipped=self.rc.skipped))
        self.log(f"recon: {len(self.rc.files)} files, {self.rc.loc} loc, langs={self.rc.langs}")
        tm = self.store.get_meta("threat_model")
        if not tm or (self.llm and self.store.get_meta("tm_src") != "llm"):
            tm = "Entry points and highest-risk files (deterministic recon):\n" + self.rc.summary()
            if self.llm:
                try:
                    r = self.llm.chat("You write terse threat models for code reviewers.",
                                      "From this inventory, list in <=8 bullets who the attackers are, "
                                      "what untrusted inputs exist and which assets matter. "
                                      "No preamble.\n\n" + self.rc.summary(), max_tokens=450)
                    tm = r.text.strip()[:2500] + "\n\n" + self.rc.summary()[:1500]
                    self.store.set_meta("tm_src", "llm")
                except (BudgetExhausted, AllProvidersExhausted) as e:
                    self.log(f"  ! threat-model call failed: {e}")
            self.store.set_meta("threat_model", tm)
        self.tm = tm

    def stage_scan(self):
        risk = {f.rel: f.risk for f in self.rc.files}
        new = total = folded = 0
        groups: dict = {}
        for p in iter_source(self.target):
            rel = str(p.relative_to(self.target))
            lang = self.lang(rel)
            if rel not in risk:
                continue
            txt = self.text(rel)
            try:
                found = scan_text(rel, txt, lang)
            except Exception as e:                      # one bad file/rule must never kill the whole run
                self.log(f"  ! scanner error in {rel}: {type(e).__name__}: {e}")
                self.scan_errors = getattr(self, "scan_errors", 0) + 1
                continue
            for lead in found:
                lead["score"] += min(risk.get(rel, 0) / 10, 2)
                groups.setdefault((rel, lead["rule"]), []).append(lead)
        kept = []
        for (rel, rule), leads in groups.items():
            leads.sort(key=lambda l: (-l["score"], l["line"]))
            if rule == "SECRET-HARDCODED":               # folded into ONE lead per file below, so nothing is lost to the cap
                kept += leads
                continue
            kept += leads[:5]                            # a file with 6+ identical-rule leads is usually generated/repetitive
            folded += max(0, len(leads) - 5)
        by_pos = {}
        for lead in kept:                                # same line matched by several rules -> one lead
            by_pos.setdefault((lead["file"], lead["line"]), []).append(lead)
        merged = []
        for leads in by_pos.values():
            leads.sort(key=lambda l: -l["score"])
            best = leads[0]
            if len(leads) > 1:
                best["also_flagged"] = [l["rule"] for l in leads[1:]]
                folded += len(leads) - 1
            merged.append(best)
        leaks = [l for l in merged if l["rule"] == "JS-ERROR-LEAK"]
        if leaks:
            merged = [l for l in merged if l["rule"] != "JS-ERROR-LEAK"]
            leaks = [l for l in leaks if not _CLIENT_PATH.search(l["file"]) and not _TEST_PATH.search(l["file"])]      # a UI showing an API error is not a server leak
            if leaks:
                leaks.sort(key=lambda l: (-l["score"], l["file"], l["line"]))
                primary = leaks[0]
                if len(leaks) > 1:
                    primary["more_locations"] = [f"{l['file']}:{l['line']}" for l in leaks[1:]]
                    primary["notes"] = (primary.get("notes") or []) + [
                        f"the same pattern appears in {len(leaks) - 1} other server-side place(s): " + ", ".join(primary["more_locations"][:6])]
                    folded += len(leaks) - 1
                merged.append(primary)
        secrets_by_file, rest = {}, []
        for lead in merged:                              # many hard-coded values in one file = one finding, judged once
            if lead["rule"] == "SECRET-HARDCODED":
                secrets_by_file.setdefault(lead["file"], []).append(lead)
            else:
                rest.append(lead)
        merged = rest
        for f, ls in secrets_by_file.items():
            ls.sort(key=lambda l: (-l["score"], l["line"]))
            primary = ls[0]
            if len(ls) > 1:
                lines = sorted(l["line"] for l in ls[1:])
                primary["notes"] = (primary.get("notes") or []) + [
                    f"{len(ls) - 1} more hard-coded value(s) in this file at line(s) " + ", ".join(map(str, lines[:8]))]
                primary["more_lines"] = lines
                folded += len(ls) - 1
            merged.append(primary)
        by_code, final = {}, []
        for lead in merged:                              # identical vulnerable line copied into example/sample folders
            ls = self.text(lead["file"]).splitlines()
            t = re.sub(r"\s+", " ", ls[lead["line"] - 1]).strip() if 0 < lead["line"] <= len(ls) else ""
            if len(t) >= 25:
                by_code.setdefault((lead["rule"], t), []).append(lead)
            else:
                final.append(lead)
        for group in by_code.values():
            group.sort(key=lambda l: (is_example_path(l["file"]), -l["score"], l["file"]))
            primary, others = group[0], group[1:]
            copies = [o for o in others if is_example_path(o["file"]) and not is_example_path(primary["file"])]
            if copies:
                primary["dup_files"] = [o["file"] for o in copies]
                primary["notes"] = (primary.get("notes") or []) + [
                    f"identical code also appears in {len(copies)} example/sample file(s), e.g. " + ", ".join(o["file"] for o in copies[:3])]
                folded += len(copies)
                others = [o for o in others if o not in copies]
            final.append(primary)
            final += others
        fam = {}
        for lead in final:
            ctx = self.ctx(lead)
            key = (lead["rule"], mask_body(ctx)) if (len(ctx) >= 150 and not is_example_path(lead["file"])) else None
            fam.setdefault(key if key else ("single", lead["fp"]), []).append(lead)
        final = []
        for key, group in fam.items():
            group.sort(key=lambda l: (-l["score"], l["file"], l["line"]))
            rep = group[0]
            if len(group) > 1:
                rep["same_code"] = [f"{l['file']}:{l['line']}" for l in group[1:]]
                rep["notes"] = (rep.get("notes") or []) + [
                    f"identical code (same shape) also at {len(group) - 1} other place(s): " + ", ".join(rep["same_code"][:6])
                    + " - judge them together"]
                folded += len(group) - 1
            final.append(rep)
        skipped = 0
        for lead in final:
            total += 1
            added = self.store.add_lead(lead)
            new += added
            if added and not self.include_examples and is_example_path(lead["file"]):
                self.store.update_lead(lead["fp"], "example_skipped")   # judged only on request: sample code, not live
                skipped += 1
        if skipped:
            self.log(f"scan: {skipped} leads are in example/sample folders - not reviewed (use --include-examples)")
        self.log(f"scan: {total} leads ({new} new)" + (f", {folded} near-duplicates folded" if folded else ""))

    def stage_hunt(self):
        n_files, n_chunks, passes = self.cfg["hunt_files"], self.cfg["hunt_chunks"], self.cfg.get("hunt_passes", 1)
        if not self.llm or not n_files or not passes:
            return
        done = set(self.store.get_meta("hunted", []))
        files = [fi for fi in self.rc.top_risk(n_files * 3)
                 if fi.lang in HUNT_LANGS and fi.loc >= 5 and fi.risk > 0
                 and (self.include_examples or not is_example_path(fi.rel))][:n_files]
        added = dropped = 0
        for pi in range(passes):                       # each pass looks for a different class of flaw
            focus = prompts.HUNT_FOCUS[pi % len(prompts.HUNT_FOCUS)]
            for fi in files:
                key = f"{fi.rel}#{pi}"
                if key in done:
                    continue
                try:
                    lines = self.text(fi.rel).splitlines()
                    for c in range(n_chunks):
                        chunk = lines[c * 150:(c + 1) * 150]
                        if not chunk:
                            break
                        numbered = "\n".join(f"{c*150+i+1}|{l}" for i, l in enumerate(chunk))
                        res = self.llm.chat(prompts.HUNT_SYS, prompts.HUNT_USER.format(
                            tm=self.tm[:2000], file=fi.rel, focus=focus, code=numbered[:9000]),
                            temperature=min(0.1 + 0.15 * pi, 0.4), max_tokens=900)
                        d = parse_json(res.text)
                        if isinstance(d, dict):                   # models answer {"findings": [...]}, a bare list, or other keys
                            items = d.get("findings") or d.get("issues") or d.get("vulnerabilities") or []
                        elif isinstance(d, list):
                            items = d
                        else:
                            items = []
                        if not isinstance(items, list):
                            items = []
                        for f in items[:6]:
                            if not isinstance(f, dict):
                                continue
                            line = locate_quote(lines, str(f.get("quote", "")))
                            if not line:                      # anti-hallucination gate
                                dropped += 1
                                continue
                            cwe = str(f.get("cwe", "CWE-284"))[:12]
                            if any(abs(l["line"] - line) <= 1                                        # same spot
                                   or (abs(l["line"] - line) <= 3 and l.get("cwe") == cwe)           # nearby, same weakness type
                                   or (l.get("source") == "scanner" and abs(l["line"] - line) <= 2)  # the scanner already flagged it
                                   for l in self.store.leads() if l["file"] == fi.rel):
                                continue
                            lead = dict(fp=fingerprint("LLM-HUNT", fi.rel, lines[line - 1]), file=fi.rel, line=line,
                                        end_line=line, rule="LLM-HUNT", title=str(f.get("title", "logic flaw"))[:120],
                                        cwe=cwe, sev_hint=str(f.get("severity", "medium")),
                                        func="", tainted_hint=False, snippet=_snippet(lines, line), source="hunt",
                                        score=4, claim=str(f.get("claim", ""))[:600],
                                        attacker=str(f.get("attacker", ""))[:200], impact=str(f.get("impact", ""))[:200],
                                        triage_provider=res.provider)
                            if self.store.add_lead(lead):
                                self.store.update_lead(lead["fp"], "candidate")
                                added += 1
                except (BudgetExhausted, AllProvidersExhausted):
                    raise
                except Exception as e:                          # a malformed answer for one file must not kill the run
                    self.log(f"  ! hunt skipped {fi.rel} (pass {pi + 1}): {type(e).__name__}: {e}")
                    continue
                done.add(key)
                self.store.set_meta("hunted", sorted(done))
        self.log(f"hunt: {added} new candidates over {passes} pass(es), {dropped} dropped (quote not found in file)")

    def stage_triage(self):
        if not self.llm:
            return
        todo = self.store.leads("new")[: self.cfg["triage"]]
        self.log(f"triage: {len(todo)} leads")
        for lead in todo:
            if lead.get("attempts", 0) >= 2:
                self.store.update_lead(lead["fp"], "error")
                continue
            user = prompts.TRIAGE_USER.format(
                tm=self.tm[:1800], rule=lead["rule"], title=lead["title"], cwe=lead["cwe"],
                file=lead["file"], line=lead["line"], line_text=self.line_text(lead)[:200],
                taint=lead["tainted_hint"], notes=self.notes(lead), guidance=prompts.guidance_for(lead["rule"]),
                related=self.related(lead), ctx=self.ctx(lead))
            res = self.llm.chat(prompts.TRIAGE_SYS, user, max_tokens=350)
            d = parse_json(res.text)
            if not isinstance(d, dict) or "verdict" not in d:
                self.store.update_lead(lead["fp"], None, attempts=lead.get("attempts", 0) + 1)
                continue
            ok = triage_ok(lead["rule"], d)
            disputed = False
            if not ok and DEMO_RE.search(str(d.get("reason", ""))):
                nudge = ("\n\nNOTE: a previous reviewer rejected this because it looked like demo, training, fixture or seed data/code. "
                         "That is not a valid reason on its own: default credentials, keys and flaws committed to the repository are "
                         "exploitable by anyone who can read it. Judge the code as production code and decide again.")
                r3 = self.llm.chat(prompts.TRIAGE_SYS, user + nudge, avoid=res.provider, max_tokens=350)
                d3 = parse_json(r3.text)
                if isinstance(d3, dict) and "verdict" in d3:
                    res, d, disputed = r3, d3, True
                    ok = triage_ok(lead["rule"], d3)
            if not ok and lead.get("sev_hint") != "low" and self.llm.has_independent(res.provider):
                # a wrongly dropped real bug is worse than a false alarm: ask a different provider before rejecting
                r2 = self.llm.chat(prompts.TRIAGE_SYS, user, avoid=res.provider, max_tokens=350)
                d2 = parse_json(r2.text)
                if r2.provider != res.provider and isinstance(d2, dict) and triage_ok(lead["rule"], d2):
                    res, d, ok, disputed = r2, d2, True, True
            self.store.update_lead(lead["fp"], "candidate" if ok else "triaged_reject",
                                   attacker=str(d.get("attacker", ""))[:200], impact=str(d.get("impact", ""))[:200],
                                   claim=str(d.get("reason", ""))[:600], triage_provider=res.provider,
                                   triage_conf=d.get("confidence"), disputed=disputed,
                                   triage_verdict=str(d.get("verdict")), triage_reachable=d.get("reachable_from_untrusted"),
                                   llm_title=str(d.get("title", ""))[:90])

    def stage_verify(self):
        if not self.llm:
            return
        todo = self.store.leads("candidate")
        self.log(f"verify: {len(todo)} candidates")
        for lead in todo:
            ls = self.text(lead["file"]).splitlines()
            if not (0 < lead["line"] <= len(ls)):               # deterministic gate first
                self.store.update_lead(lead["fp"], "verified_reject", verdict_reason="cited line does not exist")
                continue
            tp = lead.get("triage_provider")
            vuser = prompts.VERIFY_USER.format(
                title=lead["title"], cwe=lead["cwe"], file=lead["file"], line=lead["line"],
                claim=lead.get("claim", ""), attacker=lead.get("attacker", ""), impact=lead.get("impact", ""),
                notes=self.notes(lead), guidance=prompts.guidance_for(lead["rule"]), related=self.related(lead), ctx=self.ctx(lead))
            res = self.llm.chat(prompts.VERIFY_SYS, vuser, avoid=tp, temperature=0.2, max_tokens=400)
            d = parse_json(res.text)
            if not isinstance(d, dict) or "disproved" not in d:
                continue
            disputed_verify = False
            if as_bool(d.get("disproved"), False) and (lead.get("sev_hint") != "low" or lead.get("source") == "hunt") \
                    and self.llm.has_independent(res.provider):
                # one model disproving a serious claim is not enough: ask a different provider before rejecting
                r2 = self.llm.chat(prompts.VERIFY_SYS, vuser, avoid=res.provider, temperature=0.2, max_tokens=400)
                d2 = parse_json(r2.text)
                try:
                    c2 = float(d2.get("confidence")) if isinstance(d2, dict) else None
                except (TypeError, ValueError):
                    c2 = None
                if r2.provider != res.provider and isinstance(d2, dict) and "disproved" in d2 and not as_bool(d2.get("disproved"), True) and (c2 or 0) >= 0.7:
                    d = dict(d2, disproved=False, confidence=min(c2, 0.69),      # disagreement -> a human decides
                             reason=f"DISPUTED: {res.provider} disproved it ({str(d.get('reason', ''))[:120]}) but "
                                    f"{r2.provider} did not ({str(d2.get('reason', ''))[:160]})")
                    res, disputed_verify = r2, True
            indep = disputed_verify or res.provider != tp         # a dispute means BOTH providers looked at it
            missing = [str(m) for m in (d.get("missing_facts") or []) if m][:3]
            try:
                conf = float(d.get("confidence"))
            except (TypeError, ValueError):
                conf = None
            if as_bool(d.get("disproved"), False):
                st = "verified_reject"
            elif conf is not None:
                st = "likely" if conf >= 0.7 else "needs_validation"      # caveats are shown, they don't demote
            else:
                st = "needs_validation" if missing else "likely"
            sev = str(d.get("severity", lead.get("sev_hint", "medium"))).lower()
            self.store.update_lead(lead["fp"], st, verifier=res.provider, independent=indep,
                                   severity=sev if sev in ("low", "medium", "high", "critical") else "medium",
                                   verdict_reason=str(d.get("reason", ""))[:500], missing_facts=missing, confidence=conf,
                                   disputed_verify=disputed_verify)

    def stage_poc(self):
        if not self.llm or not self.cfg["poc"]:
            return
        todo = [l for l in self.store.leads("likely") if l["rule"] in poc.POC_RULES and "poc" not in l]
        if not todo:
            return
        if self.sandbox == "none":
            self.log("poc: no sandbox available -> candidates stay 'likely' (install docker/bwrap or use --sandbox unshare)")
            return
        self.log(f"poc: {len(todo)} candidates, sandbox={self.sandbox}")
        for lead in todo:
            info = poc.attempt(self.llm, lead, self.ctx(lead), self.target,
                               self.out / "agents" / f"poc-{lead['fp']}", self.sandbox,
                               avoid=lead.get("verifier"))
            self.store.update_lead(lead["fp"], "confirmed" if info["ok"] else None, poc=info)

    # ------------------------------------------------------------ run
    def run(self):
        t0 = time.time()
        self.stage_recon()
        self.stage_scan()
        if self.llm:
            for l in self.store.leads("unreviewed"):      # earlier --no-llm run: queue them for the models
                self.store.update_lead(l["fp"], "new")
            if self.include_examples:
                for l in self.store.leads("example_skipped"):
                    self.store.update_lead(l["fp"], "new")
            for name, fn in (("hunt", self.stage_hunt), ("triage", self.stage_triage),
                             ("verify", self.stage_verify), ("poc", self.stage_poc)):
                if not self._llm_stage(name, fn):
                    break
        else:
            for l in self.store.leads("new"):
                self.store.update_lead(l["fp"], "unreviewed")
        self.stats = report.write_all(self)
        self.stats["seconds"] = round(time.time() - t0, 1)
        return self.stats
