"""cargo clippy semantic-lint SAST for the rust_wasm pack.

Clippy is the pack's dedicated static analyzer (beyond cargo-audit's
supply-chain advisories); the shared wrapper lives in
:mod:`audit_core.clippy_common`. This module registers the pack's ToolSpec and
binds the pack's :class:`Finding` shape. Skips gracefully when clippy is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.clippy_common import run_clippy
from audit_core.rust_wasm.findings import Finding
from audit_core.rust_wasm.toolspec import ToolSpec, register_tool

_DETECTOR = "rust_wasm.clippy"

register_tool(ToolSpec(
    name="cargo-clippy",
    binary="cargo-clippy",
    purpose="cargo clippy semantic-lint static analysis",
    install_hint="rustup component add clippy",
))


def run_clippy_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run clippy over *program_dir* and return the tool result + findings."""
    return run_clippy(program_dir, Finding, _DETECTOR, skip_tools=skip_tools)
