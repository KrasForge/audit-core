"""Caracal (Cairo 1) integration for the Cairo pack.

Wraps Trail of Bits' Caracal static analyzer, normalising its detectors onto the
Cairo taxonomy through the shared external-analyzer plumbing. Skips gracefully
when the ``caracal`` binary is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.integrations import _external
from audit_core.cairo.toolspec import ToolSpec, register_tool

_TOOL = "caracal"
_BINARY = "caracal"
_DETECTOR = "cairo.caracal"

register_tool(ToolSpec(
    name="caracal",
    binary=_BINARY,
    purpose="Caracal static analysis for Cairo 1 / Starknet",
    install_hint="see https://github.com/crytic/caracal",
))


def run_caracal(contract_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run Caracal and return a tool result plus normalised findings."""
    return _external.run_analyzer(
        contract_dir,
        tool=_TOOL,
        binary=_BINARY,
        detector=_DETECTOR,
        argv=["detect", ".", "--json"],
        skip_tools=skip_tools,
    )
