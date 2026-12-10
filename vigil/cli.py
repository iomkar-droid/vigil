from __future__ import annotations
import argparse
import json
import sys
from pathlib import Path

from . import config, __version__
from .llm import LLM
from .pipeline import Pipeline, PROFILES


def cmd_providers(a):
    print("Configured free/local providers (set the env var to enable):")
    for p in config._DEFAULTS:
        ok = p.available
        need = (not p.model) and (p.local or p.key)
        print(f"  {'[x]' if ok else '[ ]'} {p.name:10s} model={p.model:42s} "
              f"{'(local)' if p.local else 'key: ' + str(p.key_env)}"
              f"{'  NOTE: free tier may train on prompts' if p.trains_on_data else ''}"
              f"{'  <- set VIGIL_' + p.name.upper() + '_MODEL' if need else ''}")


def _suggest_models(p):
    from .llm import http_get, HTTPFail
    try:
        ids = [m["id"] for m in http_get(p.base_url.rstrip("/") + "/models", p.key)["data"]]
    except (HTTPFail, KeyError, TypeError):
        return
    if p.name == "openrouter":
        ids = [i for i in ids if i.endswith(":free")]
    ids = [i for i in ids if not any(w in i.lower() for w in ("whisper", "tts", "guard", "embed", "safeguard"))]
    print(f"       models this key can use ({p.name}): " + ", ".join(ids[:12]))
    print(f"       then: export VIGIL_{p.name.upper()}_MODEL=<one of them>")


def cmd_check(a):
    from .llm import http_post, HTTPFail
    provs = config.load_providers()
    if not provs:
        print("No provider configured. Set GROQ_API_KEY / OPENROUTER_API_KEY / ... or start Ollama.")
        return 2
    from .llm import LLM, AllProvidersExhausted
    bad = 0
    for p in provs:
        try:
            # same code path as a real scan (reasoning settings, empty-reply detection), one provider only
            r = LLM([p], on_wait=lambda m: print("       ~ " + m)).chat("Answer in one short sentence.", "Say that you are working.", max_tokens=60)
            print(f"[ok]   {p.name:10s} {p.model}: {r.text.strip()[:60]!r}")
        except AllProvidersExhausted as e:
            bad += 1
            msg = str(e).replace("no provider could answer: ", "")
            print(f"[FAIL] {p.name:10s} {p.model}: {msg}")
            if "model" in msg.lower() and any(c in msg for c in ("HTTP 400", "HTTP 403", "HTTP 404")):
                _suggest_models(p)
    return 1 if bad else 0


def cmd_scan(a):
    target = Path(a.path).expanduser()
    if not target.is_dir():
        print(f"error: '{target}' is not a folder. Clone the repo first and pass its local path.", file=sys.stderr)
        return 2
    out = Path(a.out or Path("vigil-out") / target.resolve().name)
    llm = None
    if not a.no_llm:
        provs = config.load_providers(private=a.private, only=a.providers.split(",") if a.providers else None)
        if not provs:
            print("No LLM provider available. Set GROQ_API_KEY / GEMINI_API_KEY / OPENROUTER_API_KEY / "
                  "CEREBRAS_API_KEY, or start Ollama. Use --no-llm for scanner-only mode.", file=sys.stderr)
            return 2
        print("providers:", ", ".join(f"{p.name}({p.model})" for p in provs))
        llm = LLM(provs, budget=a.budget)
    pipe = Pipeline(target, out, llm, profile=a.profile, sandbox_pref=a.sandbox,
                    osv=not (a.private or a.no_osv), include_examples=a.include_examples)
    stats = pipe.run()
    if not stats["recon"].get("files"):
        print("warning: no source files found, so nothing was scanned.", file=sys.stderr)
    print(f"\n{stats['run_status']}: {stats['by_status']}")
    print(f"report: {out/'REPORT.md'}   data: {out/'findings.json'}   sarif: {out/'results.sarif'}")
    return 0


def cmd_bench(a):
    from .bench import run_bench
    return run_bench(a)


def main(argv=None):
    ap = argparse.ArgumentParser("vigil", description="Free-first, scanner-led, LLM-verified security audit")
    ap.add_argument("--version", action="version", version=__version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("providers").set_defaults(fn=cmd_providers)
    sub.add_parser("check", help="send one tiny request to each provider and show real errors").set_defaults(fn=cmd_check)
    s = sub.add_parser("scan")
    s.add_argument("path")
    s.add_argument("--profile", choices=list(PROFILES), default="standard")
    s.add_argument("--budget", type=int, default=None, help="max LLM calls this invocation")
    s.add_argument("--out")
    s.add_argument("--private", action="store_true", help="never use providers that train on prompts")
    s.add_argument("--providers", help="comma list, e.g. groq,ollama")
    s.add_argument("--sandbox", default="auto", choices=["auto", "docker", "bwrap", "unshare", "none"])
    s.add_argument("--no-llm", action="store_true", help="scanner-only, zero cost")
    s.add_argument("--include-examples", action="store_true",
                   help="also review leads in examples/samples/fixtures folders (skipped by default)")
    s.add_argument("--no-osv", action="store_true",
                   help="do not look up library versions in osv.dev (only name+version are sent, never code)")
    s.set_defaults(fn=cmd_scan)
    b = sub.add_parser("bench")
    b.add_argument("--no-llm", action="store_true")
    b.add_argument("--profile", choices=list(PROFILES), default="standard")
    b.add_argument("--budget", type=int, default=None)
    b.add_argument("--private", action="store_true")
    b.add_argument("--providers")
    b.add_argument("--sandbox", default="auto")
    b.set_defaults(fn=cmd_bench)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
