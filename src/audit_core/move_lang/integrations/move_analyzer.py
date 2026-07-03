"""move-analyzer integration for the Move pack.

Wraps move-analyzer's diagnostics, normalising them onto the Move taxonomy
through the shared external-analyzer plumbing. Skips gracefully when the
``move-analyzer`` binary is absent.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.move_lang.integrations import _external
from audit_core.move_lang.toolspec import ToolSpec, register_tool

_TOOL = "move-analyzer"
_BINARY = "move-analyzer"
_DETECTOR = "move.move-analyzer"

register_tool(ToolSpec(
    name="move-analyzer",
    binary=_BINARY,
    purpose="Move language server diagnostics",
    install_hint="cargo install --git https://github.com/move-language/move move-analyzer",
))


def run_move_analyzer(package_dir: Path, *, skip_tools: bool = False) -> dict:
    """Run move-analyzer diagnostics and normalise the findings."""
    return _external.run_analyzer(
        package_dir,
        tool=_TOOL,
        binary=_BINARY,
        detector=_DETECTOR,
        argv=["--diagnostics", "--json"],
        skip_tools=skip_tools,
    )
