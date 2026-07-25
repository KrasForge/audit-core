"""Subprocess and shell utilities shared across phases."""

from __future__ import annotations

import os
import shutil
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

    A missing or non-executable binary is treated the same way: ``FileNotFoundError``
    (binary not on PATH) and other ``OSError`` (e.g. present but not executable)
    are caught and returned as a return-code-127 ``CompletedProcess`` — the
    conventional "command not found" code — so a stale/incorrect ``which`` guard
    can never abort the phase. (#1060)

    Decoding uses ``errors="replace"``. ``UnicodeDecodeError`` is not an
    ``OSError`` and not a ``TimeoutExpired``, so strict decoding let a single
    non-UTF-8 byte anywhere in a tool's output (a Latin-1 source line echoed
    back by solc, say) propagate straight out of the phase — breaking the
    never-crash degradation contract. Mirrors the ``errors="replace"``
    convention every file read in the phases already uses. (#3046)
    """
    merged_env = {**os.environ, **(env or {})}
    try:
        return subprocess.run(
            cmd,
            cwd=cwd,
            capture_output=True,
            text=True,
            errors="replace",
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
    except OSError as exc:
        note = f"[runner] `{cmd[0] if cmd else ''}` could not be executed: {exc}"
        return subprocess.CompletedProcess(
            cmd, returncode=127, stdout="", stderr=note,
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
    return shutil.which(name) is not None


#: The standard ``skippedReason`` when a run is suppressed via ``--skip-tools``.
SKIP_TOOLS_REASON = "skipped (--skip-tools)"


def tool_skip_reason(
    binary: str, *, skip_tools: bool = False, install_hint: str = ""
) -> str:
    """The ``skippedReason`` for a tool that cannot run, or ``""`` if it can.

    Centralises the two standard reasons the ~40 ``run_*`` integrations each
    reproduced by hand — ``--skip-tools`` and "not found on PATH" — so the
    wording is uniform and lives in one place. *install_hint*, when given, is
    appended in parentheses (e.g. ``"tact not found on PATH (npm install …)"``).
    """
    if skip_tools:
        return SKIP_TOOLS_REASON
    if not which(binary):
        return f"{binary} not found on PATH" + (f" ({install_hint})" if install_hint else "")
    return ""


def tool_envelope(
    tool: str, binary: str, *, skip_tools: bool = False, install_hint: str = ""
) -> tuple[dict, bool]:
    """Build the base ``{tool, ran, ok, skippedReason}`` result envelope.

    Returns ``(envelope, should_run)`` where *should_run* is ``True`` only when
    the tool is available and not skipped. Callers run the tool when
    *should_run*, set ``ran``/``ok`` from the process result, and add any
    tool-specific keys. This is the shared home for the copy-pasted skip guard
    (#1655)::

        env, should_run = tool_envelope("slither", "slither", skip_tools=skip_tools)
        if should_run:
            proc = run(cmd, cwd=repo, timeout=timeout)
            env["ran"] = True
            env["ok"] = proc.returncode == 0
    """
    reason = tool_skip_reason(binary, skip_tools=skip_tools, install_hint=install_hint)
    env = {"tool": tool, "ran": False, "ok": False, "skippedReason": reason}
    return env, not reason


def log(phase: str, msg: str) -> None:
    """Emit a timestamped log line to stderr."""
    print(f"[{phase}] {msg}", file=sys.stderr)
