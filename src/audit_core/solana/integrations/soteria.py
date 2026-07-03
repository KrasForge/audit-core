"""Soteria integration for the Solana pack.

Wraps the Soteria static analyzer using the shared external-analyzer plumbing,
normalising its findings onto the Solana taxonomy. Skips gracefully when the
``soteria`` binary is absent. L3X and radar can be added the same way later.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.integrations import _external
from audit_core.solana.toolspec import ToolSpec, register_tool

_TOOL = "soteria"
_BINARY = "soteria"
_DETECTOR = "solana.soteria"

register_tool(ToolSpec(
    name="soteria",
    binary=_BINARY,
    purpose="Soteria static analysis for Solana programs",
    install_hint="see https://www.soteria.dev",
))


def run_soteria(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run Soteria and return a tool result plus normalised findings."""
    return _external.run_analyzer(
        program_dir,
        tool=_TOOL,
        binary=_BINARY,
        detector=_DETECTOR,
        argv=["-analyzeAll", "."],
        skip_tools=skip_tools,
    )
