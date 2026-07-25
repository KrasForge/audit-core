"""Every MCP tool must have a CLI subcommand, and vice versa. (#2208)

CLAUDE.md states the framework "exposes the whole pipeline two ways: a CLI
(``audit-core``) and an **MCP server**". That invariant was enforced nowhere:
per-tool parity tests exist, but nothing asserted the two surfaces as a whole.
Phase 6D's ``economic-modeling`` orchestrator was wired to the MCP server and
had no CLI subcommand at all, so a CLI-only consumer (CI, scripted, non-MCP)
could not reach the phase even though its renderer and model shipped in the repo
(#2208). The mirror-image gaps — config a CLI flag reached and the MCP tool did
not — were #2196 (disclosure policy), #2222 (prior findings) and #2226 (p7
params).

This pins the mapping so a new tool on one surface fails CI until it exists on
the other, or until the asymmetry is recorded below as a decision.
"""

from __future__ import annotations

import pytest

from audit_core.cli import _subparser_action, build_parser
from audit_core.mcp_server import mcp

# MCP tool → CLI subcommand, where the two names differ by more than
# underscore/dash. Each entry is a real command, just named for its surface.
_NAME_MAP: dict[str, str] = {
    "export_sarif": "sarif",
    "tools_report": "doctor",
    "economic_attack_paths": "economic-paths",
    "erc_compliance": "erc-compliance-diff",
    "known_exploit_matching": "known-exploits",
    "storage_layout_diff": "storage-layout-viz",
    "vm_semantic_diff": "vm-diff",
    "scenario_harness_generator": "scenario-harness",
    "assumption_liveness_analysis": "assumption-liveness",
    "config_interaction_analysis": "config-interaction",
    "message_lifecycle_analysis": "message-lifecycle",
    "oapp_integration_misuse_analysis": "oapp-integration-misuse",
    "promote_to_exploit_candidate": "promote-candidate",
    # prepare/apply handshake pairs are `<thing>-prepare` / `<thing>-apply`.
    "prepare_severity_decisions": "severity-decisions-prepare",
    "apply_severity_decisions": "severity-decisions-apply",
    "prepare_author_fields": "author-fields-prepare",
    "apply_author_field_proposals": "author-fields-apply",
    "prepare_refutations": "refutations-prepare",
    "apply_refutations": "refutations-apply",
    "prepare_rootcause_verdicts": "rootcause-verdicts-prepare",
    "apply_rootcause_verdicts": "rootcause-verdicts-apply",
    "prepare_finding_proposals": "finding-proposals-prepare",
    "apply_finding_proposals": "finding-proposals-apply",
    "prepare_report_writeups": "report-writeups-prepare",
    "apply_report_writeups": "report-writeups-apply",
}

# MCP tools that deliberately have no CLI subcommand. Each needs a reason —
# an entry here is a recorded decision; anything else is drift.
_MCP_ONLY: dict[str, str] = {
    # Session controls for the MCP transport itself. A CLI process has no
    # session to gate or re-configure, so there is nothing to expose.
    "set_phase": "MCP session control — narrows the visible tool set per phase",
    "set_verbosity": "MCP session control — terse vs full returns per session",
    "list_tool_groups": "MCP session introspection — the phase gating groups",
    "list_artifacts": "MCP resource discovery — the audit://<name> URIs",
    "load_config": "MCP session control — loads config into the live server",
    # Introspection of the *other* MCP servers this one composes with; a CLI
    # run has no MCP client and no server connections to report on.
    "list_external_servers": "MCP-only — enumerates connected external servers",
    "check_external_server_env": "MCP-only — checks external servers' API keys",
    # The CLI *is* the pipeline runner; `audit-core <phase>` composes directly.
    "run_pipeline": "MCP-only — the CLI composes phases as subcommands instead",
}

# CLI subcommands that deliberately have no MCP tool. Same contract.
_CLI_ONLY: dict[str, str] = {}


def _cli_names() -> set[str]:
    """Every registered core subcommand name, including aliases."""
    sub = _subparser_action(build_parser(include_packs=False))
    return set(sub.choices)


def _expected_cli_name(tool: str) -> str:
    return _NAME_MAP.get(tool, tool.replace("_", "-"))


@pytest.mark.parametrize("tool", sorted(mcp._tool_manager._tools))
def test_every_mcp_tool_has_a_cli_subcommand(tool: str) -> None:
    if tool in _MCP_ONLY:
        pytest.skip(f"MCP-only by decision: {_MCP_ONLY[tool]}")
    expected = _expected_cli_name(tool)
    assert expected in _cli_names(), (
        f"MCP tool {tool!r} has no CLI subcommand (looked for {expected!r}). "
        f"CLAUDE.md promises the pipeline is exposed both ways — add the "
        f"subcommand, add a _NAME_MAP entry if it is named differently, or "
        f"record the asymmetry in _MCP_ONLY with a reason."
    )


def test_mcp_only_entries_are_real_tools() -> None:
    """The allow-list must not outlive the tools it excuses."""
    stale = set(_MCP_ONLY) - set(mcp._tool_manager._tools)
    assert not stale, f"_MCP_ONLY names tools that no longer exist: {sorted(stale)}"


def test_name_map_entries_are_real_on_both_sides() -> None:
    tools = set(mcp._tool_manager._tools)
    names = _cli_names()
    stale_tools = set(_NAME_MAP) - tools
    assert not stale_tools, f"_NAME_MAP names dead MCP tools: {sorted(stale_tools)}"
    stale_cli = set(_NAME_MAP.values()) - names
    assert not stale_cli, f"_NAME_MAP names dead CLI subcommands: {sorted(stale_cli)}"


def test_economic_modeling_is_reachable_from_both_surfaces() -> None:
    """The specific gap #2208 filed: 6D was the only p6 orchestrator with no
    CLI subcommand, so Phase 6D was unreachable for a CLI-only consumer."""
    assert "economic-modeling" in _cli_names()
    assert "economic_modeling" in mcp._tool_manager._tools
