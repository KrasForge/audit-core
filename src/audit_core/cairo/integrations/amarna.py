"""amarna (Cairo 0) integration for the Cairo pack.

Wraps Trail of Bits' amarna static analyzer for Cairo 0 targets, normalising its
findings onto the Cairo taxonomy through the shared external-analyzer plumbing.
Skips gracefully when the ``amarna`` binary is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.integrations import _external
from audit_core.cairo.toolspec import ToolSpec, register_tool

_TOOL = "amarna"
_BINARY = "amarna"
_DETECTOR = "cairo.amarna"

register_tool(ToolSpec(
    name="amarna",
    binary=_BINARY,
    purpose="amarna static analysis for Cairo 0",
    install_hint="pip install amarna (https://github.com/crytic/amarna)",
))


def run_amarna(contract_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run amarna and return a tool result plus normalised findings."""
    return _external.run_analyzer(
        contract_dir,
        tool=_TOOL,
        binary=_BINARY,
        detector=_DETECTOR,
        argv=[".", "-o", "-"],
        skip_tools=skip_tools,
    )
