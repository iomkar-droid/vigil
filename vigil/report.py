"""findings.json, REPORT.md and SARIF, all derived from the store."""
from __future__ import annotations
import json
from collections import Counter

SHOW = ["confirmed", "likely", "needs_validation", "unreviewed"]
REJECTED = ["triaged_reject", "verified_reject"]
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
LABEL = {
    "confirmed": "CONFIRMED - reproduced by a sandboxed test",
    "likely": "LIKELY - two reviews agree, not reproduced",
    "needs_validation": "NEEDS VALIDATION - a fact outside the code decides it",
    "unreviewed": "UNREVIEWED - scanner lead only (no LLM was used)",
}


def _sev(l):
    return str(l.get("severity") or l.get("sev_hint") or "medium")


def _finding(l):
    return {k: l.get(k) for k in (
        "fp", "status", "rule", "title", "llm_title", "cwe", "file", "line", "func", "source", "attacker", "impact",
        "claim", "more_lines", "more_locations", "same_code", "disputed_verify", "dup_files", "also_flagged", "verdict_reason", "missing_facts", "verifier", "independent", "triage_provider")} | {
        "severity": _sev(l) if l["status"] != "unreviewed" else None,
        "poc": ({k: l["poc"].get(k) for k in ("ok", "sandbox", "attempts", "stdout", "note", "script")}
                if l.get("poc") else None)}


def write_all(p) -> dict:
    leads = p.store.leads()
    by = Counter(l["status"] for l in leads)
    shown = sorted([l for l in leads if l["status"] in SHOW],
                   key=lambda l: (SHOW.index(l["status"]), SEV_ORDER.get(_sev(l), 9), l["file"], l["line"]))
    rej = [l for l in leads if l["status"] in REJECTED]
    usage = p.store.usage_summary()
    rc = p.store.get_meta("recon", {})
    incomplete = bool(p.stop_reason) or by.get("new", 0) > 0 or by.get("candidate", 0) > 0
    fails = {k: {"count": v[0], "last": v[1]} for k, v in (getattr(p.llm, "failures", None) or {}).items()}
    hunted = sorted({k.rsplit("#", 1)[0] for k in p.store.get_meta("hunted", [])})
    meta = dict(hunted_files=hunted, hunt_candidates=sum(1 for l in leads if l.get("source") == "hunt"), provider_failures=fails, target=str(p.target), profile=p.profile, sandbox=p.sandbox, recon=rc,
                leads_total=len(leads), by_status=dict(by), usage=usage,
                run_status="incomplete" if incomplete else "complete", stop_reason=p.stop_reason)
    (p.out / "findings.json").write_text(json.dumps(
        {"meta": meta, "findings": [_finding(l) for l in shown],
         "rejected": [{"fp": l["fp"], "rule": l["rule"], "file": l["file"], "line": l["line"],
                       "reason": l.get("verdict_reason") or l.get("claim")} for l in rej]}, indent=2))
    (p.out / "REPORT.md").write_text(_md(p, meta, shown, rej, by))
    (p.out / "results.sarif").write_text(json.dumps(_sarif(shown), indent=2))
    return meta


def _md(p, meta, shown, rej, by):
    L = [f"# Vigil security report", "",
         f"Target: `{meta['target']}`  |  profile: **{meta['profile']}**  |  sandbox: **{meta['sandbox']}**  |  "
         f"run: **{meta['run_status']}**", ""]
    if meta["stop_reason"]:
        L += [f"> Run stopped early: {meta['stop_reason']}. Re-run the same command to resume.", ""]
    L += ["## Summary", "", "| status | count |", "|---|---|"]
    for s in SHOW + REJECTED + ["new", "candidate", "error", "example_skipped"]:
        if by.get(s):
            L.append(f"| {s} | {by[s]} |")
    sk = by.get("example_skipped", 0)
    L += ["", "## Coverage (what this run did and did not do)", "",
          f"- {meta['recon'].get('files', 0)} source files, {meta['recon'].get('loc', 0)} lines, "
          f"languages {meta['recon'].get('langs')}",
          f"- {meta['leads_total']} leads (scanner rules + LLM hunt); LLM triage then an independent verifier, "
          "then a sandboxed PoC for supported classes.",
          *([f"- Hunt stage read {len(meta['hunted_files'])} file(s) for logic bugs the scanner cannot see "
             f"({meta['hunt_candidates']} candidate(s)): " + ", ".join(meta["hunted_files"][:8])] if meta.get("hunted_files") else
            (["- Hunt stage did not run (quick profile or no LLM)."] if meta["profile"] == "quick" or not p.llm else [])),
          *([f"- {sk} lead(s) in example/sample folders were NOT reviewed (run with --include-examples to review them)."] if sk else []),
          "- A clean report is NOT proof of safety: scanner rules, a free-tier model and one pass miss things. "
          "Run again (more profiles/models) to widen coverage.", ""]
    if meta["usage"] or meta.get("provider_failures"):
        L += ["## LLM usage", ""] + [f"- {u['provider']}: {u['n']} calls, {u['tin'] or 0} in / {u['tout'] or 0} out tokens"
                                      for u in meta["usage"]]
        L += [f"- WARNING {k}: {v['count']} failed requests, last: {v['last'][:160]}"
              for k, v in meta.get("provider_failures", {}).items()]
        same = sum(1 for l in shown if l["status"] in ("likely", "needs_validation") and l.get("independent") is False)
        if same:
            L += [f"- WARNING {same} finding(s) were verified by the same provider that found them (no independent check)."]
        L += [""]
    L += ["## Findings", ""]
    if not shown:
        L += ["_Nothing survived validation in this run._", ""]
    cur = None
    for l in shown:
        if l["status"] != cur:
            cur = l["status"]
            L += [f"### {LABEL[cur]}", ""]
        sev = _sev(l) if l["status"] != "unreviewed" else l.get("sev_hint", "?") + " (hint)"
        L += [f"**{l.get('llm_title') or l['title']}**  `{l['file']}:{l['line']}`  - {l['rule']} / {l['cwe']} / severity: {sev}", ""]
        if l.get("attacker") or l.get("impact"):
            L += [f"- Attacker: {l.get('attacker','')}. Impact: {l.get('impact','')}"]
        if l.get("claim"):
            L += [f"- Finder: {l['claim']}"]
        if l.get("same_code"):
            L += [f"- Identical code, so the same verdict applies, also at {len(l['same_code'])} other place(s): " + ", ".join(l["same_code"][:10])]
        if l.get("more_locations"):
            L += [f"- Same pattern in {len(l['more_locations'])} other server-side place(s): " + ", ".join(l["more_locations"][:10])]
        if l.get("disputed_verify"):
            L += ["- NOTE: the two providers disagreed on this one - read both views above before deciding."]
        if l.get("more_lines"):
            L += [f"- {len(l['more_lines'])} more similar value(s) in the same file at line(s) " + ", ".join(map(str, l["more_lines"][:8]))]
        if l.get("dup_files"):
            L += [f"- Identical code also in {len(l['dup_files'])} example/sample file(s), e.g. " + ", ".join(l["dup_files"][:3])]
        if l.get("also_flagged"):
            L += ["- Same line also matched: " + ", ".join(l["also_flagged"])]
        if l.get("verdict_reason"):
            ind = "independent model" if l.get("independent") else "SAME model family (not independent)"
            L += [f"- Verifier ({l.get('verifier')}, {ind}): {l['verdict_reason']}"]
        if l.get("missing_facts"):
            L += ["- Unresolved: " + "; ".join(l["missing_facts"])]
        if l.get("poc"):
            po = l["poc"]
            L += [f"- PoC ({po.get('sandbox')}): {'reproduced' if po.get('ok') else 'not reproduced - ' + str(po.get('note'))}"]
            if po.get("stdout"):
                L += [f"  - output: `{po['stdout'].strip()[:200]}`"]
        L.append("")
    if rej:
        L += ["## Rejected (kept for audit trail)", ""] + [
            f"- `{l['file']}:{l['line']}` {l['rule']} (verdict={l.get('triage_verdict')}, reachable={l.get('triage_reachable')}): "
            f"{(l.get('verdict_reason') or l.get('claim') or '')[:160]}"
            for l in rej] + [""]
    return "\n".join(L)


def _sarif(shown):
    lvl = {"confirmed": "error", "likely": "warning", "needs_validation": "note", "unreviewed": "note"}
    rules = {l["rule"]: {"id": l["rule"], "shortDescription": {"text": l["title"]}} for l in shown}
    return {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "vigil", "rules": list(rules.values())}},
                      "results": [{"ruleId": l["rule"], "level": lvl[l["status"]],
                                   "message": {"text": f"[{l['status']}] {l['title']}"},
                                   "locations": [{"physicalLocation": {
                                       "artifactLocation": {"uri": l["file"]},
                                       "region": {"startLine": l["line"]}}}],
                                   "partialFingerprints": {"vigil/v1": l["fp"]}} for l in shown]}]}
