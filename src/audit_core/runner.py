"""Subprocess and shell utilities shared across phases."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

RAW_DIR_NAME = "raw"


def run(
    cmd: list[str],
    cwd: Path,
    timeout: int = 600,
    env: dict | None = None,
) -> subprocess.CompletedProcess:
    """Run a subprocess, capture output, never raise on non-zero exit or timeout.

    On timeout the child is killed and a ``CompletedProcess`` with return code
    124 (the conventional timeout code) and any partial output is returned rather
    than propagating ``TimeoutExpired`` — so one hanging tool degrades gracefully
    (callers see a non-zero run and can fall back) instead of aborting the whole
    phase. (#1060)
    """
    merged_env = {**os.environ, **(env or {})}
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            timeout=timeout,
            env=merged_env,
        )
    except subprocess.TimeoutExpired as exc:
        def _text(v: object) -> str:
            if v is None:
                return ""
            return v.decode("utf-8", "replace") if isinstance(v, bytes) else str(v)

        stderr = _text(exc.stderr)
        note = f"[runner] `{cmd[0] if cmd else ''}` timed out after {timeout}s"
        return subprocess.CompletedProcess(
            cmd, returncode=124, stdout=_text(exc.stdout),
            stderr=(stderr + "\n" + note) if stderr else note,
        )


def save_raw(output_dir: Path | None, name: str, content: str | None) -> None:
    """Persist raw tool output to <output_dir>/raw/<name>.txt."""
    if output_dir is None or not content:
        return
    raw_dir = output_dir / RAW_DIR_NAME
    raw_dir.mkdir(parents=True, exist_ok=True)
    (raw_dir / f"{name}.txt").write_text(content)


def which(name: str) -> bool:
    """Check whether a binary is on PATH."""
    return (
        subprocess.run(["which", name], capture_output=True, text=True).returncode == 0
    )


def log(phase: str, msg: str) -> None:
    """Emit a timestamped log line to stderr."""
    print(f"[{phase}] {msg}", file=sys.stderr)
