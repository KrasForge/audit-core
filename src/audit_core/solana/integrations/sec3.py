"""Sec3 X-ray integration for the Solana pack.

Wraps the Sec3 X-ray static analyzer, normalising its findings onto the Solana
taxonomy through the shared external-analyzer plumbing. Skips gracefully when
the ``x-ray`` binary is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.solana.integrations import _external
from audit_core.solana.toolspec import ToolSpec, register_tool

_TOOL = "sec3 x-ray"
_BINARY = "x-ray"
_DETECTOR = "solana.sec3-xray"

register_tool(ToolSpec(
    name="sec3-xray",
    binary=_BINARY,
    purpose="Sec3 X-ray static analysis for Solana programs",
    install_hint="see https://www.sec3.dev (X-ray / Pro)",
))


def run_sec3(program_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run Sec3 X-ray and return a tool result plus normalised findings."""
    return _external.run_analyzer(
        program_dir,
        tool=_TOOL,
        binary=_BINARY,
        detector=_DETECTOR,
        argv=["audit", "--format", "json"],
        skip_tools=skip_tools,
    )
