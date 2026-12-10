"""Automated testing: ask the LLM for a PoC, run it in the sandbox against an
untouched COPY of the target, and accept it only if the effect is observed."""
from __future__ import annotations
import re
import shutil
from pathlib import Path
from . import prompts, sandbox
from .recon import SKIP_DIRS

CANARY_RULES = {"PY-EVAL-EXEC", "PY-OS-COMMAND", "PY-SHELL-TRUE", "PY-DESERIALIZE", "PY-YAML-LOAD", "PY-SSTI"}
POC_RULES = {**{r: "canary" for r in CANARY_RULES}, "PY-SQL-INJECTION": "data", "PY-PATH-TRAVERSAL": "path"}
# the PoC must not fake its own evidence by writing files itself
_SELF_WRITE = re.compile(r"""open\([^)]*['"][wax+]|write_text|write_bytes|\.touch\(|os\.mknod|shutil\.(copy|move)|os\.rename""")
_CODE = re.compile(r"```(?:python)?\s*\n(.*?)```", re.S)


def work_copy(target: Path, dest: Path):
    def ignore(d, names):
        return [n for n in names if n in SKIP_DIRS or n.endswith((".pyc", ".db", ".sqlite"))]
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(target, dest, ignore=ignore)


def module_name(rel: str) -> str:
    return re.sub(r"\.py$", "", rel).replace("/", ".")


def guard(script: str) -> str | None:
    if _SELF_WRITE.search(script):
        return "script writes files itself (would fake the evidence)"
    if "VIGIL_CONFIRMED" not in script:
        return "script has no VIGIL_CONFIRMED marker"
    if re.search(r"\b(socket|requests|urllib|http\.client)\b", script):
        return "script uses the network"
    return None


def attempt(llm, lead: dict, ctx: str, target: Path, agent_dir: Path, mode: str, avoid=None, tries=2):
    kind = POC_RULES.get(lead["rule"])
    if not kind or mode == "none":
        return dict(ok=False, note="no PoC template for this class" if not kind else "no sandbox available")
    feedback = ""
    info = dict(ok=False, note="poc generation failed")
    for n in range(tries):
        user = prompts.POC_USER.format(
            title=lead["title"], cwe=lead["cwe"], file=lead["file"], module=module_name(lead["file"]),
            ctx=ctx, proof_rule=prompts.PROOF_RULES[kind], feedback=feedback)
        res = llm.chat(prompts.POC_SYS, user, avoid=avoid, temperature=0.2 + 0.2 * n, max_tokens=700)
        m = _CODE.search(res.text)
        script = m.group(1) if m else res.text
        bad = guard(script)
        if bad:
            feedback = f"\nYour previous attempt was rejected: {bad}. Fix that."
            continue
        scratch, work = agent_dir / "scratch", agent_dir / "work"
        if scratch.exists():
            shutil.rmtree(scratch)
        scratch.mkdir(parents=True)
        work_copy(target, work)
        (scratch / "poc.py").write_text(script)
        r = sandbox.run_python(mode, scratch, work, "poc.py")
        canary_ok = (scratch / "vigil_canary").exists() if kind == "canary" else True
        confirmed = r.returncode == 0 and "VIGIL_CONFIRMED:" in r.stdout and canary_ok
        info = dict(ok=confirmed, script=script, stdout=r.stdout[-800:], stderr=r.stderr[-400:],
                    sandbox=r.mode, attempts=n + 1, provider=res.provider,
                    note="" if confirmed else "effect not observed")
        if confirmed:
            return info
        feedback = f"\nPrevious attempt did not reproduce. Output was: {r.stdout[-300:]} {r.stderr[-300:]}"
    return info
