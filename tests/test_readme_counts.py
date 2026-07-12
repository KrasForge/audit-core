"""Guard against the README / AGENTS.md capability counts drifting from source.

These headline numbers (CLI subcommands, MCP tools) were manually maintained
and silently fell out of date (#1658). This test recomputes them from the
source of truth and asserts the docs match, so a new command or tool that
forgets to update the docs fails CI instead of shipping stale numbers.
"""

from __future__ import annotations

import re
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_CLI = _ROOT / "src" / "audit_core" / "cli.py"
_MCP = _ROOT / "src" / "audit_core" / "mcp_server.py"
_README = _ROOT / "README.md"
_AGENTS = _ROOT / "AGENTS.md"


def _cli_subcommand_count() -> int:
    """Top-level CLI subcommands = ``sub.add_parser(...)`` calls (single,
    non-nested subparsers group in ``main()``)."""
    return len(re.findall(r"\bsub\.add_parser\(", _CLI.read_text()))


def _mcp_tool_count() -> int:
    """MCP tools = ``@mcp.tool()`` decorators."""
    return len(re.findall(r"@mcp\.tool\(\)", _MCP.read_text()))


def test_readme_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} CLI subcommands" in _README.read_text(), (
        f"README.md must state '{n} CLI subcommands' (found {n} sub.add_parser "
        f"calls in cli.py); update README when adding/removing a subcommand."
    )


def test_readme_mcp_tool_count_matches_source() -> None:
    n = _mcp_tool_count()
    assert f"{n} MCP tools" in _README.read_text(), (
        f"README.md must state '{n} MCP tools' (found {n} @mcp.tool() decorators "
        f"in mcp_server.py); update README when adding/removing an MCP tool."
    )


def test_agents_md_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} subcommands" in _AGENTS.read_text(), (
        f"AGENTS.md must state '{n} subcommands' (found {n} sub.add_parser "
        f"calls in cli.py); keep it in sync with the README."
    )
