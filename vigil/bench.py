"""Benchmark: score a run against a known-vulnerable app (recall / precision)."""
from __future__ import annotations
import json
import shutil
import tempfile
from pathlib import Path

from . import config
from .llm import LLM
from .pipeline import Pipeline

BENCH_ROOT = Path(__file__).resolve().parent.parent / "bench"
REPORTED = {"confirmed", "likely", "needs_validation", "unreviewed"}


def score(app_dir: Path, leads: list[dict], tol: int = 1):
    exp = json.loads((app_dir / "expected.json").read_text())["true_positives"]
    want = []
    for e in exp:
        lines = (app_dir / e["file"]).read_text().splitlines()
        ln = next((i + 1 for i, l in enumerate(lines) if e["marker"] in l), None)
        want.append(dict(e, line=ln))
    rep = [l for l in leads if l["status"] in REPORTED]
    hit, used = [], set()
    for w in want:
        m = next((l for l in rep if l["file"] == w["file"] and abs(l["line"] - w["line"]) <= tol), None)
        if m:
            hit.append((w, m))
            used.add(m["fp"])
    fps = [l for l in rep if l["fp"] not in used]
    missed = [w for w in want if w not in [h[0] for h in hit]]
    prec = len(hit) / len(rep) if rep else 0.0
    return dict(expected=len(want), reported=len(rep), true_pos=len(hit), false_pos=len(fps),
                recall=round(len(hit) / len(want), 2), precision=round(prec, 2),
                missed=[w["kind"] for w in missed], false_positives=[f"{l['file']}:{l['line']} {l['rule']}" for l in fps])


def run_bench(a) -> int:
    app = BENCH_ROOT / "vulnapp"
    out = Path(tempfile.mkdtemp(prefix="vigil-bench-"))
    llm = None
    if not a.no_llm:
        provs = config.load_providers(private=a.private, only=a.providers.split(",") if a.providers else None)
        if not provs:
            print("no LLM provider configured; use --no-llm for the scanner-only benchmark")
            return 2
        llm = LLM(provs, budget=a.budget)
    pipe = Pipeline(app, out, llm, profile=a.profile, sandbox_pref=a.sandbox, log=lambda *x: None)
    pipe.run()
    res = score(app, pipe.store.leads())
    res["mode"] = "scanner-only" if a.no_llm else f"llm({a.profile})"
    print(json.dumps(res, indent=2))
    shutil.rmtree(out, ignore_errors=True)
    return 0
