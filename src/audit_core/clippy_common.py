"""Shared ``cargo clippy`` semantic-lint wrapper for the Rust-family packs.

Clippy is a real static analyzer for Rust — it flags correctness, suspicious and
complexity lints beyond what ``cargo-audit`` (supply-chain) or the pack's own
detectors cover. Packs that have no dedicated third-party SAST (rust_wasm,
stylus) wrap it through this shared helper: each pack's ``integrations/clippy.py``
registers its ToolSpec and calls :func:`run_clippy` with its own ``Finding``
class (the same cross-pack-reuse pattern used for Kani and Scout). Runs
``cargo clippy --message-format=json``, normalises the diagnostics onto the
pack's finding shape, and degrades gracefully when the toolchain is absent. The
parser is exercised directly against captured output, so a seeded lint is caught
even without clippy installed.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Protocol

from audit_core.runner import run, tool_envelope


class _FindingLike(Protocol):
    def to_dict(self) -> dict: ...


def parse_diagnostics(raw: str, finding_cls: Callable[..., _FindingLike], detector: str) -> list[dict]:
    """Parse ``cargo clippy --message-format=json`` ndjson into findings."""
    out: list[dict] = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if not isinstance(obj, dict) or obj.get("reason") != "compiler-message":
            continue
        msg = obj.get("message")
        if not isinstance(msg, dict):
            continue
        level = msg.get("level", "")
        if level not in ("warning", "error"):
            continue
        code = msg.get("code")
        lint = code.get("code", "") if isinstance(code, dict) else ""
        # Only surface clippy's own lints as SAST findings, not plain rustc
        # warnings (unused imports etc.), which are noise for a security pass.
        if not lint.startswith("clippy::"):
            continue
        spans = [s for s in (msg.get("spans") or []) if isinstance(s, dict)]
        file = ""
        src_line = 0
        if spans:
            primary = next((s for s in spans if s.get("is_primary")), spans[0])
            file = str(primary.get("file_name", ""))
            src_line = primary.get("line_start", 0) or 0
        out.append(finding_cls(
            detector=detector,
            category=lint,
            severity="high" if level == "error" else "low",
            confidence=0.6,
            message=str(msg.get("message", ""))[:500],
            file=file,
            line=src_line,
        ).to_dict())
    return out


def run_clippy(program_dir: Path, finding_cls: Callable[..., _FindingLike], detector: str,
               *, skip_tools: bool = False, timeout: int = 600) -> dict:
    """Run ``cargo clippy`` and return a tool result plus normalised findings."""
    program_dir = Path(program_dir).resolve()
    result, should_run = tool_envelope("cargo-clippy", "cargo-clippy", skip_tools=skip_tools,
                                       install_hint="rustup component add clippy")
    result["findings"] = []
    if not should_run:
        return result

    proc = run(["cargo", "clippy", "--message-format=json", "--", "-W", "clippy::all"],
               cwd=program_dir, timeout=timeout)
    result["ran"] = True
    findings = parse_diagnostics(proc.stdout or "", finding_cls, detector)
    result["ok"] = proc.returncode == 0 and not findings
    result["findings"] = findings
    return result
