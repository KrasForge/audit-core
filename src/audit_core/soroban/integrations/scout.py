"""CoinFabrik Scout integration for the soroban pack.

Scout is a static analyzer covering both ink! and Soroban; the shared wrapper
lives in :mod:`audit_core.scout_common`. This module registers the pack's
ToolSpec and binds the pack's :class:`Finding` shape. Skips gracefully when the
``cargo-scout-audit`` plugin is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.scout_common import run_scout
from audit_core.soroban.findings import Finding
from audit_core.soroban.toolspec import ToolSpec, register_tool

_DETECTOR = "soroban.scout"

register_tool(ToolSpec(
    name="scout",
    binary="cargo-scout-audit",
    purpose="CoinFabrik Scout static analysis (cargo scout-audit)",
    install_hint="cargo install cargo-scout-audit",
))


def run_scout_audit(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run Scout over *program_dir* and return the tool result + findings."""
    return run_scout(program_dir, Finding, _DETECTOR, skip_tools=skip_tools)
