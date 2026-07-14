"""Guard against the README / AGENTS.md capability counts drifting from source.

These headline numbers (CLI subcommands, MCP tools) were manually maintained
and silently fell out of date (#1658). This test recomputes them from the
source of truth and asserts the docs match, so a new command or tool that
forgets to update the docs fails CI instead of shipping stale numbers.

Counts are taken by **introspecting the actual registered surface**, not by
counting ``add_parser`` / ``@mcp.tool()`` source literals (#1683). Literal
counting broke as soon as subcommands/tools were registered from a table: a
loop that calls ``add_parser`` once still registers N commands, and literal
counting would make the docs understate the real surface. Introspection counts
what is actually registered regardless of how it is wired.
"""

from __future__ import annotations

from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_README = _ROOT / "README.md"
_AGENTS = _ROOT / "AGENTS.md"
# The canonical tool-surface reference under docs/. It restates the same two
# headline counts and — because only README/AGENTS were pinned — silently
# drifted out of date while they stayed correct. Pin it too so the whole docs/
# tree can't repeat #1658.
_TOOL_SURFACE = _ROOT / "docs" / "tool-surface.md"


def _cli_subcommand_count() -> int:
    """Core CLI subcommands = distinct subparsers registered in
    ``build_parser(include_packs=False)`` (the seamed language packs are
    counted separately and excluded here, matching the README's "N CLI
    subcommands" headline). Aliases point at the same subparser object, so
    distinct objects — not choice keys — is the true command count."""
    from audit_core.cli import _subparser_action, build_parser

    sub = _subparser_action(build_parser(include_packs=False))
    return len({id(parser) for parser in sub.choices.values()})


def _mcp_tool_count() -> int:
    """MCP tools = the tools actually registered on the server."""
    from audit_core.mcp_server import mcp

    return len(mcp._tool_manager._tools)


def test_readme_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} CLI subcommands" in _README.read_text(), (
        f"README.md must state '{n} CLI subcommands' (found {n} core "
        f"subcommands registered in build_parser); update README when "
        f"adding/removing a subcommand."
    )


def test_readme_mcp_tool_count_matches_source() -> None:
    n = _mcp_tool_count()
    assert f"{n} MCP tools" in _README.read_text(), (
        f"README.md must state '{n} MCP tools' (found {n} tools registered on "
        f"the MCP server); update README when adding/removing an MCP tool."
    )


def test_agents_md_cli_subcommand_count_matches_source() -> None:
    n = _cli_subcommand_count()
    assert f"{n} subcommands" in _AGENTS.read_text(), (
        f"AGENTS.md must state '{n} subcommands' (found {n} core subcommands "
        f"registered in build_parser); keep it in sync with the README."
    )


def test_tool_surface_doc_counts_match_source() -> None:
    text = _TOOL_SURFACE.read_text()
    n_cli = _cli_subcommand_count()
    n_mcp = _mcp_tool_count()
    assert f"{n_cli} core subcommands" in text, (
        f"docs/tool-surface.md must state '{n_cli} core subcommands'; the docs/ "
        f"tree drifted from the live surface once because only README/AGENTS "
        f"were pinned — update it when adding/removing a subcommand."
    )
    assert f"{n_mcp} tools" in text, (
        f"docs/tool-surface.md must state '{n_mcp} tools'; update it when "
        f"adding/removing an MCP tool."
    )
