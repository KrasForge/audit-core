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
    """Run a subprocess, capture output, never raise on non-zero exit."""
    merged_env = {**os.environ, **(env or {})}
    return subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=merged_env,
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
