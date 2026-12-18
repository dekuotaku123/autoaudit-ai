"""Wrappers around external scanners: Bandit, Semgrep, Gitleaks.

Hardening against an untrusted repository influencing the scan:
  * bandit: our own --ini file (otherwise bandit loads `.bandit` from the target), --ignore-nosec
    (nosec lines are reported and then marked as suppressed by our pipeline, so they stay visible)
  * semgrep: local rule pack only (no registry download), metrics off, --x-ignore-semgrepignore-files,
    --no-git-ignore
  * gitleaks: explicit --config, ignore-file path pointed at an empty directory, --ignore-gitleaks-allow,
    report written to /dev/stdout (raw secret values stay in memory, never on disk)
All scanners run as subprocesses with timeouts; none of them executes repository code.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from app.engine.types import ScannerRun

HERE = Path(__file__).resolve().parent
SEMGREP_RULES = HERE / "semgrep_rules"
BANDIT_INI = HERE / "bandit.ini"
GITLEAKS_CONFIG = HERE / "gitleaks.toml"
EXCLUDE_DIRS = ["node_modules", ".git", "vendor", "dist", "build", ".venv", "venv", "__pycache__", "third_party"]


@dataclass
class ExternalResult:
    run: ScannerRun
    items: list[dict] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)  # gitleaks raw values (memory only)


def _tool_version(cmd: list[str]) -> str | None:
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=30, check=False)
        return (out.stdout or out.stderr).strip().splitlines()[0][:80] if (out.stdout or out.stderr) else None
    except (OSError, subprocess.TimeoutExpired):
        return None


def _env() -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"),
        "HOME": os.environ.get("HOME", "/tmp"),
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "LANG": "C.UTF-8",
    }


def _run(cmd: list[str], timeout: int, cwd: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False, env=_env(), cwd=cwd)


def run_bandit(root: str, timeout: int) -> ExternalResult:
    start = time.monotonic()
    if not shutil.which("bandit"):
        return ExternalResult(ScannerRun("bandit", "skipped", error="bandit not installed"))
    cmd = ["bandit", "-r", root, "-f", "json", "-q", "--exit-zero", "--ignore-nosec", "--ini", str(BANDIT_INI),
           "-x", ",".join(f"*/{d}/*" for d in EXCLUDE_DIRS)]
    try:
        proc = _run(cmd, timeout)
    except subprocess.TimeoutExpired:
        return ExternalResult(ScannerRun("bandit", "timeout", duration_ms=int((time.monotonic() - start) * 1000), error="timed out"))
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return ExternalResult(ScannerRun("bandit", "failed", duration_ms=int((time.monotonic() - start) * 1000),
                                         error="could not parse bandit output"))
    items = data.get("results", [])
    errors = data.get("errors", [])
    run = ScannerRun("bandit", "completed", _tool_version(["bandit", "--version"]), len(items),
                     int((time.monotonic() - start) * 1000), detail={"parse_errors": len(errors)})
    return ExternalResult(run, items)


def run_semgrep(root: str, timeout: int) -> ExternalResult:
    start = time.monotonic()
    if not shutil.which("semgrep"):
        return ExternalResult(ScannerRun("semgrep", "skipped", error="semgrep not installed"))
    cmd = ["semgrep", "scan", "--config", str(SEMGREP_RULES), "--json", "--metrics=off", "--disable-version-check",
           "--no-git-ignore", "--x-ignore-semgrepignore-files", "--timeout", "20", "--max-target-bytes", "1000000",
           "--quiet", "--jobs", "2"]
    for d in EXCLUDE_DIRS:
        cmd += ["--exclude", d]
    cmd.append(root)
    try:
        proc = _run(cmd, timeout)
    except subprocess.TimeoutExpired:
        return ExternalResult(ScannerRun("semgrep", "timeout", duration_ms=int((time.monotonic() - start) * 1000), error="timed out"))
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return ExternalResult(ScannerRun("semgrep", "failed", duration_ms=int((time.monotonic() - start) * 1000),
                                         error=f"could not parse semgrep output (exit {proc.returncode})"))
    items = data.get("results", [])
    run = ScannerRun("semgrep", "completed", data.get("version") or _tool_version(["semgrep", "--version"]), len(items),
                     int((time.monotonic() - start) * 1000), detail={"errors": len(data.get("errors", []))})
    return ExternalResult(run, items)


def run_gitleaks(root: str, timeout: int) -> ExternalResult:
    start = time.monotonic()
    if not shutil.which("gitleaks"):
        return ExternalResult(ScannerRun("gitleaks", "skipped", error="gitleaks not installed"))
    with tempfile.TemporaryDirectory(prefix="gl-ignore-") as empty_dir:
        cmd = ["gitleaks", "dir", root, "--config", str(GITLEAKS_CONFIG), "--report-format", "json",
               "--report-path", "/dev/stdout", "--no-banner", "--exit-code", "0", "--log-level", "error",
               "--gitleaks-ignore-path", empty_dir, "--ignore-gitleaks-allow", "--max-target-megabytes", "2"]
        try:
            proc = _run(cmd, timeout)
        except subprocess.TimeoutExpired:
            return ExternalResult(ScannerRun("gitleaks", "timeout", duration_ms=int((time.monotonic() - start) * 1000), error="timed out"))
    try:
        items = json.loads(proc.stdout or "[]")
    except json.JSONDecodeError:
        return ExternalResult(ScannerRun("gitleaks", "failed", duration_ms=int((time.monotonic() - start) * 1000),
                                         error=f"could not parse gitleaks output (exit {proc.returncode})"))
    secrets = [i.get("Secret") for i in items if i.get("Secret")]
    # strip raw values from the items so they cannot be persisted accidentally
    for i in items:
        i.pop("Secret", None)
        i.pop("Match", None)
    run = ScannerRun("gitleaks", "completed", _tool_version(["gitleaks", "version"]), len(items),
                     int((time.monotonic() - start) * 1000))
    return ExternalResult(run, items, secrets)


def relpath(path: str, root: str) -> str:
    try:
        return Path(path).resolve().relative_to(Path(root).resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix().lstrip("/")
