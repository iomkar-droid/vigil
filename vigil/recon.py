"""Deterministic reconnaissance: inventory, languages, entry points, risk ranking."""
from __future__ import annotations
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from .scanners import EXT_LANG, is_example_path, _TEST_PATH

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "target",
             ".tox", ".mypy_cache", "vendor", "site-packages", ".idea", ".next", "vigil-out"}
MAX_BYTES = 400_000

ENTRY = re.compile(
    r"@\w+\.(route|get|post|put|delete|patch)\(|\b(app|router|server)\.(get|post|put|delete|patch|use)\(|"
    r"\bpath\(|\burl\(|http\.HandleFunc|@(Get|Post|Request)Mapping|argparse|click\.command|sys\.argv|"
    r"def\s+(lambda_)?handler\(|if __name__ == ['\"]__main__['\"]")
REQ_INPUT = re.compile(r"\b(?:req|request)\.(?:body|params|query|headers|cookies|files?)\b|\bctx\.(?:query|params|request)\b|"
                       r"\{[^}]*\b(?:params|query|body)\b[^}]*\}\s*:\s*(?:\w+\.)?Request")
SINKS = re.compile(r"\.(?:findOne|findAll|findByPk|findAndCountAll|update|destroy|create|save|query|execute|raw|aggregate)\s*\(|"
                   r"\b(?:readFile|createReadStream|sendFile|exec|spawn|fetch|axios|redirect)\w*\s*\(")
RISK_WORDS = re.compile(r"(?i)\b(auth|login|password|passwd|token|session|jwt|upload|download|admin|"
                        r"permission|role|sql|query|exec|deserial|pickle|template|redirect|webhook|"
                        r"crypto|encrypt|sign|verify|cookie|csrf|cors)\b")


LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "npm-shrinkwrap.json", "composer.lock",
             "pipfile.lock", "poetry.lock", "cargo.lock", "go.sum", "gemfile.lock", "bun.lockb"}
I18N_DIRS = {"i18n", "locales", "locale", "translations", "l10n", "lang", "languages"}
JSON_OK = re.compile(r"(?i)config|settings|secret|credential|env|firebase|service[-_]?account")


@dataclass
class FileInfo:
    rel: str
    lang: str | None
    loc: int
    entries: int
    risk: float


@dataclass
class Recon:
    target: str
    files: list[FileInfo] = field(default_factory=list)
    skipped: int = 0

    @property
    def loc(self):
        return sum(f.loc for f in self.files)

    @property
    def langs(self):
        d = {}
        for f in self.files:
            if f.lang:
                d[f.lang] = d.get(f.lang, 0) + f.loc
        return dict(sorted(d.items(), key=lambda kv: -kv[1]))

    def top_risk(self, n):
        # live code always ranks ahead of example/sample code, whatever the raw score
        return sorted([f for f in self.files if f.lang], key=lambda f: (is_example_path(f.rel), -f.risk, f.rel))[:n]

    def entry_files(self):
        return [f for f in self.files if f.entries]

    def summary(self) -> str:
        ents = ", ".join(f.rel for f in self.entry_files()[:15]) or "none detected"
        langs = ", ".join(f"{k}:{v}" for k, v in self.langs.items())
        tree = "\n".join(f"  {f.rel} ({f.loc} loc)" for f in self.top_risk(25))
        return f"Languages (loc): {langs}\nEntry-point files: {ents}\nHighest-risk files:\n{tree}"


def read_text(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_BYTES:
            return None
        b = p.read_bytes()
        if b"\x00" in b[:2048]:
            return None
        return b.decode("utf-8", errors="replace")
    except OSError:
        return None


def iter_source(target: Path):
    for root, dirs, files in os.walk(target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not d.startswith(".tox"))
        for f in sorted(files):
            yield Path(root) / f


def recon(target: Path) -> Recon:
    rc = Recon(str(target))
    for p in iter_source(target):
        lang = EXT_LANG.get(p.suffix.lower())
        if not lang and p.suffix.lower() not in {".env", ".yml", ".yaml", ".json", ".toml", ".ini", ".cfg", ".sh"}:
            continue
        rel_parts = p.relative_to(target).parts
        if p.name.lower() in LOCKFILES or any(x.lower() in I18N_DIRS for x in rel_parts[:-1]) or \
                (p.suffix.lower() == ".json" and not JSON_OK.search(p.name)):
            rc.skipped += 1                     # lock files, translations, data json: only noise for a security scan
            continue
        txt = read_text(p)
        if txt is None:
            rc.skipped += 1
            continue
        entries = len(ENTRY.findall(txt))
        words = len(RISK_WORDS.findall(txt))
        rel = str(p.relative_to(target))
        reqs, sinks = len(REQ_INPUT.findall(txt)), len(SINKS.findall(txt))
        # attack surface = places request data enters + places it can do damage (capped so one giant file can't dominate)
        risk = min(entries, 30) * 3 + min(reqs, 15) * 2 + min(sinks, 15) * 1.5 + min(words, 30) * 0.5
        if is_example_path(rel):
            risk *= 0.3                           # sample/example code should not win the hunt budget
        if _TEST_PATH.search(rel):
            risk = 0.0                            # tests are never hunted
        rc.files.append(FileInfo(rel, lang, txt.count("\n") + 1, entries, risk))
    return rc


def _exact(spec: str):
    v = re.sub(r"^[\^~>=<\s]+", "", spec.split("||")[0].split()[0] if spec.split() else "")
    return (v, not re.search(r"[\^~><*xX|]", spec)) if re.match(r"\d", v) else (None, False)


def read_deps(target: Path) -> dict:
    """name -> {version, exact, eco} from package.json (+lockfile) / requirements.txt (best effort)."""
    import json
    deps = {}
    pj = target / "package.json"
    if pj.is_file():
        try:
            d = json.loads(pj.read_text(errors="replace"))
            lock = {}
            pl = target / "package-lock.json"
            if pl.is_file():
                try:
                    L = json.loads(pl.read_text(errors="replace"))
                    lock = {k.split("node_modules/")[-1]: v.get("version") for k, v in (L.get("packages") or {}).items() if k}
                    lock.update({k: v.get("version") for k, v in (L.get("dependencies") or {}).items()})
                except (ValueError, OSError, AttributeError):
                    pass
            for k in ("dependencies", "devDependencies"):
                for n, spec in (d.get(k) or {}).items():
                    v, ex = _exact(str(spec))
                    if lock.get(n):
                        v, ex = lock[n], True
                    deps[n] = {"version": v or str(spec), "exact": ex, "eco": "npm", "known": bool(v)}
        except (ValueError, OSError, AttributeError):
            pass
    rq = target / "requirements.txt"
    if rq.is_file():
        for line in rq.read_text(errors="replace").splitlines():
            m = re.match(r"\s*([A-Za-z0-9_.\-]+)\s*==\s*([\w.]+)", line)
            if m and not line.lstrip().startswith("#"):
                deps[m.group(1).lower()] = {"version": m.group(2), "exact": True, "eco": "PyPI", "known": True}
    return deps
