"""Run untrusted proof-of-concept scripts with no network and tight limits.

Tiers (strongest first): docker > bwrap > unshare. 'none' means we refuse to
execute anything and the finding stays needs_validation.

The unshare tier isolates network + PID and applies resource limits, but it does
NOT make the host filesystem read-only. Treat it as the weak tier and use it
only on a throwaway machine/container.
"""
from __future__ import annotations
import os
import shutil
import subprocess
from dataclasses import dataclass
from pathlib import Path


@dataclass
class RunResult:
    mode: str
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def detect(preferred: str = "auto") -> str:
    order = ["docker", "bwrap", "unshare"] if preferred == "auto" else [preferred]
    for m in order:
        if m == "none":
            return "none"
        if m == "docker" and shutil.which("docker") and \
                subprocess.run(["docker", "image", "inspect", "python:3.12-slim"],
                               capture_output=True).returncode == 0:
            return "docker"
        if m == "bwrap" and shutil.which("bwrap"):
            return "bwrap"
        if m == "unshare" and shutil.which("unshare") and shutil.which("prlimit") and \
                subprocess.run(["unshare", "--net", "--pid", "--fork", "--mount-proc", "true"],
                               capture_output=True).returncode == 0:
            return "unshare"
    return "none"


def _env(target_dir: str, scratch_dir: str) -> dict:
    return {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": scratch_dir, "TMPDIR": scratch_dir,
            "PYTHONDONTWRITEBYTECODE": "1", "VIGIL_TARGET": target_dir, "VIGIL_SCRATCH": scratch_dir,
            "LANG": "C.UTF-8"}


def run_python(mode: str, scratch: Path, target_copy: Path, script: str,
               timeout: int = 20, mem_mb: int = 256) -> RunResult:
    scratch = scratch.resolve()
    target_copy = target_copy.resolve()
    if mode == "none":
        return RunResult("none", 125, "", "no sandbox available", False)
    if mode == "docker":
        cmd = ["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
               "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "64",
               "--memory", f"{mem_mb}m", "--cpus", "0.5", "-e", "VIGIL_TARGET=/work",
               "-e", "VIGIL_SCRATCH=/scratch", "-e", "HOME=/scratch", "-e", "PYTHONDONTWRITEBYTECODE=1",
               "-v", f"{target_copy}:/work:ro", "-v", f"{scratch}:/scratch:rw", "-w", "/scratch",
               "python:3.12-slim", "timeout", str(timeout), "python", f"/scratch/{script}"]
        env = None
    elif mode == "bwrap":
        cmd = ["bwrap", "--unshare-all", "--die-with-parent", "--new-session",
               "--ro-bind", "/usr", "/usr", "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
               "--symlink", "usr/bin", "/bin", "--proc", "/proc", "--dev", "/dev",
               "--ro-bind", str(target_copy), "/work", "--bind", str(scratch), "/scratch",
               "--chdir", "/scratch", "--clearenv",
               "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "HOME", "/scratch",
               "--setenv", "VIGIL_TARGET", "/work", "--setenv", "VIGIL_SCRATCH", "/scratch",
               "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
               "timeout", str(timeout), "python3", f"/scratch/{script}"]
        env = {}
    else:  # unshare (weak): no network, own PID ns, rlimits, scrubbed env, scratch cwd
        py = shutil.which("python3") or "/usr/bin/python3"
        cmd = ["unshare", "--net", "--pid", "--fork", "--mount-proc", "--kill-child",
               "prlimit", f"--as={mem_mb * 1024 * 1024}", "--cpu=15", "--nproc=64",
               "--fsize=10485760", "--nofile=128", "--core=0",
               "timeout", str(timeout), py, str(scratch / script)]
        env = _env(str(target_copy), str(scratch))
    try:
        p = subprocess.run(cmd, cwd=str(scratch), env=env, capture_output=True, text=True,
                           timeout=timeout + 10)
        return RunResult(mode, p.returncode, p.stdout[-4000:], p.stderr[-2000:], p.returncode == 124)
    except subprocess.TimeoutExpired:
        return RunResult(mode, 124, "", "wall-clock timeout", True)
