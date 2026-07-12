"""CLI ↔ MCP scan-producer parity guard (#1681 / #1683).

Every ``*-scan`` CLI subcommand must have a matching ``*_scan`` MCP tool and
vice versa. Issue #1681 was exactly this drift: ``process-defect-scan`` was
runnable from the CLI but had no MCP producer tool. This test recomputes both
sets from the source of truth (the CLI subparser registrations and the live MCP
tool registry) so any future scan added on one side but not the other fails CI
instead of shipping a silent gap.
"""

from __future__ import annotations

from audit_core.mcp_server import mcp


def _cli_scan_subcommands() -> set[str]:
    """CLI subcommand names ending in ``-scan`` (the static-analysis producers).

    Introspects the built parser (like ``test_readme_counts``) rather than
    scanning source, so table-driven scans registered from ``_SCAN_SPECS``
    (#1683) are counted alongside the explicitly-registered ones.
    """
    from audit_core.cli import _subparser_action, build_parser

    sub = _subparser_action(build_parser(include_packs=False))
    return {name for name in sub.choices if name.endswith("-scan")}


def _mcp_scan_tools() -> set[str]:
    """Registered MCP tools whose name ends in ``_scan``."""
    return {name for name in mcp._tool_manager._tools if name.endswith("_scan")}


def _normalize(cli_name: str) -> str:
    """CLI subcommand names are dash-cased; MCP tool names are snake_cased."""
    return cli_name.replace("-", "_")


def test_every_cli_scan_has_an_mcp_tool() -> None:
    cli = {_normalize(n) for n in _cli_scan_subcommands()}
    mcp_scans = _mcp_scan_tools()
    missing = cli - mcp_scans
    assert not missing, (
        f"CLI *-scan subcommands with no matching MCP tool: {sorted(missing)}. "
        f"Add an @mcp.tool() mirroring the CLI handler (see #1681)."
    )


def test_every_mcp_scan_has_a_cli_subcommand() -> None:
    cli = {_normalize(n) for n in _cli_scan_subcommands()}
    mcp_scans = _mcp_scan_tools()
    extra = mcp_scans - cli
    assert not extra, (
        f"MCP *_scan tools with no matching CLI subcommand: {sorted(extra)}. "
        f"Add the CLI subparser or rename to keep CLI↔MCP parity (see #1683)."
    )


def test_scan_parity_is_nontrivial() -> None:
    """Sanity: the guard actually enumerated a substantial scan set (so a
    regex/registry regression that empties one side is itself caught)."""
    assert len(_cli_scan_subcommands()) >= 50
    assert len(_mcp_scan_tools()) >= 50
