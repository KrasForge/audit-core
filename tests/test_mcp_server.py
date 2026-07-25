"""Tests for the audit-core MCP server."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.mcp_server import (
    _ARTIFACT_MAP,
    _EXTERNAL_SERVERS,
    _resolve,
    _write_and_return,
    mcp,
    read_artifact,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── helper tests ───────────────────────────────────────────────────────


def test_resolve_defaults(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    r, o = _resolve(str(repo), None)
    assert r == repo
    assert o == repo / "audit-output"


def test_resolve_custom_output(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    r, o = _resolve(str(repo), "/tmp/out")
    assert r == repo
    assert o == Path("/tmp/out")


def test_resolve_rejects_a_path_that_is_not_a_directory(tmp_path: Path) -> None:
    # Unlike 20 of the 29 p1 CLI handlers, `_resolve` had no `is_dir()` guard,
    # so a mistyped or hallucinated repo path created
    # `<typo>/audit-output/p1_fingerprinting/` and returned a normal success
    # payload — `ercsDetected: 0`, `contracts: 0` — which the agent reads as a
    # clean verdict on a target that was never opened. (#2729)
    import pytest

    from audit_core.mcp_server import RepoNotFound

    with pytest.raises(RepoNotFound):
        _resolve(str(tmp_path / "typo"), None)
    a_file = tmp_path / "a-file"
    a_file.write_text("x")
    with pytest.raises(RepoNotFound):
        _resolve(str(a_file), None)
    assert not (tmp_path / "typo").exists()


def test_resolve_honours_the_project_config_output_dir(tmp_path: Path) -> None:
    # `cli.main()` applies the config file's `output-dir` to every subcommand;
    # the MCP server hardcoded `audit-output`, so a project with
    # `output-dir = "reports"` had its artifacts split across two trees and
    # `_upstream()` then read the wrong, empty one. (#2987)
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".audit-core.toml").write_text('output-dir = "reports"\n')
    _r, o = _resolve(str(repo), None)
    assert o == repo / "reports"


def test_write_and_return(tmp_path: Path) -> None:
    p = tmp_path / "sub" / "test.json"
    data = {"key": "value"}
    result = asyncio.run(_write_and_return(p, data))
    assert result == data
    assert p.exists()
    assert json.loads(p.read_text()) == data


# ── tool registration ─────────────────────────────────────────────────


def test_all_tools_registered() -> None:
    tools = list(mcp._tool_manager._tools.keys())
    expected = [
        "validate", "export_sarif", "review_diff", "load_config", "run_pipeline",
        "engagement_source",
        "scope_recon", "provenance_check", "target_profile",
        "effort_estimate", "deployment_set", "sbom",
        "engagement_terms", "build_targets", "intake",
        "environment_setup", "skeleton", "surface_scan", "control_plane_scan",
        "value_flow_scan", "value_flow_completeness",
        "dependency_scan", "test_scan", "doc_recon",
        "metadata_fingerprint", "selector_fingerprint", "abi_fingerprint",
        "structural_fingerprint", "similarity_fingerprint",
        "fork_delta",
        "zk_provenance",
        "fingerprinting_questions",
        "forge_coverage", "hardhat_coverage",
        "source_level_arch_viz", "storage_layout_viz", "storage_layout_diff",
        "erc_compliance",
        "bytecode_arch_viz",
        "graph_analysis",
        "return_value_assumptions", "token_compatibility_matrix",
        "read_only_reentrancy", "permit2_scan", "integration_packs_scan",
        "composability_scan",
        "trust_boundaries", "attack_scenarios", "threat_tooling",
        "spec_reconstruction",
        "adversary_hypotheses", "expected_policies",
        "message_catalog", "cross_instance_invariants",
        "review_planning",
        "checklist",
        "boundary_analysis", "environment_audit", "threat_outputs",
        "vm_semantic_diff",
        "state_machine_analysis",
        "message_lifecycle_analysis",
        "config_interaction_analysis",
        "oapp_integration_misuse_analysis",
        "cross_chain_code_scan",
        "assumption_liveness_analysis",
        "scenario_harness_generator",
        "standard_static_analyzers", "custom_pattern_matching",
        "bytecode_evm_analysis", "viz_arch_extraction",
        "rounding_scan", "reentrancy",
        "oracle_scan", "arithmetic_scan", "access_scan", "proxy_scan",
        "dos_scan", "mev_scan", "slippage_scan", "lowlevel_scan", "randomness_scan",
        "vrf_scan", "vault_scan",
        "governance_scan", "bridge_scan", "gas_scan", "validation_scan", "nft_scan",
        "emergency_scan", "pragma_scan", "ethvalue_scan", "storage_scan",
        "stuck_value_scan", "spec_conformance_scan",
        "encoding_scan", "erc20_scan", "balance_scan", "gasparam_scan",
        "unicode_scan", "oracle_guard_scan", "account_compat_scan",
        "identifier_scan", "context_hazard_scan",
        "hook_scan", "eip7702_scan", "aa_scan", "async_vault_scan",
        "restaking_scan", "intent_scan", "modular_account_scan",
        "tba_scan", "account_sig_scan", "xerc20_scan", "aa_ext_scan",
        "erc3009_scan", "erc2771_scan", "safe_module_scan", "permit_scan",
        "token_standard_scan",
        "checkpoint_scan", "transient_scan", "attested_settlement_scan",
        "precompile_crypto_scan", "fiat_shamir_scan", "selfdestruct_scan",
        "l2_scan", "accrual_scan", "callback_auth_scan",
        "array_length_scan", "pause_coverage_scan", "codeless_call_scan",
        "code_hygiene_scan", "vyper_scan",
        "scan_all",
        "detector_benchmark",
        "token_scan", "signature_scan",
        "process_defect_scan",
        "triage_workflow", "cross_referencing", "fp_classification",
        "triage_output",
        "correlate", "taint_scan",
        "known_exploit_matching", "coverage_analysis",
        "review_prep", "surface_sweep", "review_workspace",
        "add_finding", "add_suspicious_site",
        "promote_to_exploit_candidate", "add_untested_invariant",
        "test_prep", "test_workspace", "derive_invariants", "invariant_discharge",
        "gen_invariants",
        "two_instance_harness",
        "halmos_check",
        "certora_prep",
        "scribble_arm",
        "smtcheck",
        "formal_verify",
        "mutation_test",
        "gas_dos_test",
        "incentive_sim",
        "fork_test",
        "async_composition",
        "lifecycle_review",
        "business_logic_review",
        "test_results",
        "exploit_prep", "exploit_validation", "validated_findings",
        "economic_modeling", "exploit_chains", "optimal_exploit_chains",
        "economic_optimum",
        "profitability_ledger",
        "economic_attack_paths",
        "prepare_author_fields",
        "apply_author_field_proposals",
        "prepare_finding_proposals",
        "apply_finding_proposals",
        "prepare_severity_decisions",
        "apply_severity_decisions",
        "prepare_report_writeups",
        "apply_report_writeups",
        "prepare_rootcause_verdicts",
        "apply_rootcause_verdicts",
        "prepare_refutations",
        "apply_refutations",
        "pack_bridge",
        "severity_prep", "severity_calibration", "severity_triage",
        "report_prep", "report_validation", "report_write",
        "disclosure",
        "remediation_check", "remediation_review", "remediation_finalize",
        "monitoring_setup", "monitor_scaffold", "monitor_finalize",
        "coverage_dashboard", "reaudit_delta",
        "scope_conflicts", "scope_signoff",
        "list_artifacts",
        "list_external_servers", "check_external_server_env",
        "tools_report",
        # phase-gating control tools (audit_core.mcp_phases)
        "list_tool_groups", "set_phase", "set_verbosity",
    ]
    for name in expected:
        assert name in tools, f"missing tool: {name}"
    assert len(tools) == len(expected)


# ── resource registration ─────────────────────────────────────────────


def test_artifact_map_completeness() -> None:
    """All major artifacts are in the map."""
    assert "fingerprint.json" in _ARTIFACT_MAP
    assert "threat-model.json" in _ARTIFACT_MAP
    assert "static-analysis.json" in _ARTIFACT_MAP
    assert "review-prep.json" in _ARTIFACT_MAP
    assert "review-workspace.json" in _ARTIFACT_MAP
    assert "findings.json" in _ARTIFACT_MAP
    assert "suspicious-sites.json" in _ARTIFACT_MAP
    assert "exploit-candidates.json" in _ARTIFACT_MAP
    assert "untested-invariants.json" in _ARTIFACT_MAP
    assert "test-results.json" in _ARTIFACT_MAP
    assert "visualizations.json" in _ARTIFACT_MAP
    assert "graph-analysis.json" in _ARTIFACT_MAP
    assert "p3-visualizations.json" in _ARTIFACT_MAP
    assert "target-profile.json" in _ARTIFACT_MAP
    assert "remediation.json" in _ARTIFACT_MAP
    assert "monitoring.json" in _ARTIFACT_MAP
    assert "report-prep.json" in _ARTIFACT_MAP
    assert "report-validation.json" in _ARTIFACT_MAP
    assert "report.json" in _ARTIFACT_MAP
    assert "mutation-results.json" in _ARTIFACT_MAP
    assert "gas-dos.json" in _ARTIFACT_MAP
    assert "fork-testing.json" in _ARTIFACT_MAP
    assert "exploit-chains.json" in _ARTIFACT_MAP
    assert "async-composition.json" in _ARTIFACT_MAP
    assert "disclosure.json" in _ARTIFACT_MAP
    assert "lifecycle-review.json" in _ARTIFACT_MAP
    assert "business-logic-review.json" in _ARTIFACT_MAP
    assert "incentive-simulation.json" in _ARTIFACT_MAP
    assert "adversary-hypotheses.json" in _ARTIFACT_MAP
    assert "skeleton.json" in _ARTIFACT_MAP
    assert len(_ARTIFACT_MAP) == 107


def test_read_artifact_unknown() -> None:
    result = read_artifact("nonexistent.json")
    parsed = json.loads(result)
    assert "error" in parsed


def test_read_artifact_missing_file(tmp_path: Path) -> None:
    import audit_core.mcp_server as mod
    old = mod._resource_root
    mod._resource_root = tmp_path
    try:
        result = read_artifact("fingerprint.json")
        parsed = json.loads(result)
        assert "error" in parsed
        assert "not found" in parsed["error"]
    finally:
        mod._resource_root = old


def test_read_artifact_success(tmp_path: Path) -> None:
    import audit_core.mcp_server as mod
    old = mod._resource_root

    data = {"scope": {"nsloc": 1000}}
    _write(
        tmp_path / "p1_fingerprinting" / "fingerprint.json",
        json.dumps(data),
    )
    mod._resource_root = tmp_path
    try:
        result = read_artifact("fingerprint.json")
        parsed = json.loads(result)
        assert parsed == data
    finally:
        mod._resource_root = old


# ── tool invocations (via call_tool) ──────────────────────────────────


@pytest.fixture
def event_loop():
    loop = asyncio.new_event_loop()
    yield loop
    loop.close()


def _call_tool(name: str, args: dict) -> dict:
    """Synchronously call an MCP tool and parse the JSON response."""
    result = asyncio.run(
        mcp.call_tool(name, args),
    )
    text = result[0].text
    return json.loads(text)


def test_scope_recon_tool(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    _write(tmp_path / "src" / "Token.sol", "contract Token {}")

    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("scope_recon", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert data["target"]["framework"] == "foundry"
    assert len(data["inScope"]) >= 1
    # Also wrote to disk
    out_path = tmp_path / "audit-output" / "p0_scoping" / "scope.json"
    assert out_path.exists()


def test_monitor_finalize_threads_manual_levers(tmp_path: Path) -> None:
    # #1246/#1245: MCP monitor_finalize accepts escalation / re_audit_workflow /
    # re_audit_scope + last_diff_reviewed and threads them into monitoring.json
    # (CLI↔MCP parity — previously these manual levers had no MCP field).
    data = _call_tool("monitor_finalize", {
        "repo": str(tmp_path),
        "escalation": ["alice@oncall", "0xMultisig"],
        "re_audit_workflow": {"name": "re-audit", "action": "diff-aware-audit"},
        "re_audit_scope": "diff v1..v2",
        "last_diff_reviewed": "abc123",
    })
    assert data["incidentResponse"]["escalationTree"] == ["alice@oncall", "0xMultisig"]
    assert data["continuousAudit"]["reAuditScope"] == "diff v1..v2"
    assert data["continuousAudit"]["lastDiffReviewed"] == "abc123"
    assert data["continuousAudit"]["reAuditWorkflow"]["name"] == "re-audit"
    assert data["status"] == "re-audit-triggered"


def test_triage_workflow_accepts_skip_tools_and_custom_rules(tmp_path: Path) -> None:
    # #1280: MCP triage_workflow must accept skip_tools + custom_rules_path
    # (cross-referencing parity with the CLI --custom-rules / --skip-tools).
    rules = tmp_path / "rules.json"
    _write(rules, json.dumps([{"pattern": "reentr", "action": "dismiss",
                               "reason": "known"}]))
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("triage_workflow", {
            "repo": str(tmp_path),
            "skip_tools": True,
            "custom_rules_path": str(rules),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "confirmedLeads" in data
    assert "suspicious" in data


def test_severity_prep_tool_runs_with_corpus(tmp_path: Path) -> None:
    # #1280: MCP severity_prep loads the historical corpus internally (parity
    # with the CLI); it must run cleanly and emit the artifact.
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_prep", {"repo": str(tmp_path)}),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "findings" in data
    assert (tmp_path / "audit-output" / "p7_severity_triage"
            / "severity-prep.json").exists()


def test_review_prep_tool(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "V.sol", """
contract V {
    function w() external {
        msg.sender.transfer(1);
    }
}
""")
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("review_prep", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert len(data["transferSites"]) >= 1
    out_path = tmp_path / "audit-output" / "p4_manual_review" / "review-prep.json"
    assert out_path.exists()


def test_review_workspace_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("review_workspace", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    out_path = tmp_path / "audit-output" / "p4_manual_review" / "review-workspace.json"
    assert out_path.exists()


def test_remediation_check_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("remediation_check", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "fixes" in data
    assert "deployment" in data
    assert "scannerHealth" in data


def test_provenance_check_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("provenance_check", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "commit" in data
    assert "submodules" in data


def test_tool_writes_output_to_custom_dir(tmp_path: Path) -> None:
    out = tmp_path / "custom-out"
    loop = asyncio.new_event_loop()
    loop.run_until_complete(
        mcp.call_tool("scope_recon", {
            "repo": str(tmp_path),
            "output_dir": str(out),
            "skip_tools": True,
        }),
    )
    loop.close()
    assert (out / "p0_scoping" / "scope.json").exists()


def test_environment_setup_tool(tmp_path: Path) -> None:
    _write(tmp_path / "foundry.toml", "[profile.default]")
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("environment_setup", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "compiler" in data or "framework" in data or "build" in data


def test_surface_scan_tool(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "A.sol", "contract A {}")
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("surface_scan", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_trust_boundaries_tool(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "B.sol", "contract B {}")
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("trust_boundaries", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_standard_static_analyzers_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("standard_static_analyzers", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_triage_workflow_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("triage_workflow", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    # Verify full pipeline ran (3.2.1 → 3.2.2 → 3.2.3 → 3.2.4)
    assert "confirmedLeads" in data
    assert "dismissed" in data


def test_process_defect_scan_tool_writes(tmp_path: Path) -> None:
    # #1681 — CLI↔MCP parity: process-defect-scan folds class-36 findings into
    # static-analysis.json, reading the Phase 0 readiness gate and 4.15 review.
    _write(tmp_path / "src" / "Token.sol", "contract Token {}")
    _write(
        tmp_path / "audit-output" / "p0_scoping" / "intake.json",
        json.dumps({"documentationReadiness": {"score": 1}}),
    )
    data = _call_tool("process_defect_scan", {"repo": str(tmp_path)})
    assert isinstance(data, dict)
    assert "runs" in data
    out_path = (
        tmp_path / "audit-output" / "p3_automated_triage" / "static-analysis.json"
    )
    assert out_path.exists()
    assert any(
        run.get("tool") == "process-defect-scan" for run in data["runs"]
    )


def test_coverage_dashboard_tool_writes(tmp_path: Path) -> None:
    # #1681 — CLI↔MCP parity: coverage_dashboard degrades cleanly with no
    # upstream artefacts and writes coverage.json.
    data = _call_tool("coverage_dashboard", {"repo": str(tmp_path)})
    assert isinstance(data, dict)
    out_path = tmp_path / "audit-output" / "p8_reporting" / "coverage.json"
    assert out_path.exists()


def test_reaudit_delta_tool_writes(tmp_path: Path) -> None:
    # #1681 — CLI↔MCP parity: reaudit_delta diffs a baseline findings file
    # against current findings and writes reaudit-delta.json.
    baseline = tmp_path / "baseline.json"
    _write(baseline, json.dumps({"findings": [{"id": "F-1", "title": "old"}]}))
    data = _call_tool(
        "reaudit_delta", {"repo": str(tmp_path), "baseline": str(baseline)},
    )
    assert isinstance(data, dict)
    assert "scope" in data
    out_path = (
        tmp_path / "audit-output" / "p10_monitoring" / "reaudit-delta.json"
    )
    assert out_path.exists()


def test_test_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("test_prep", {
            "repo": str(tmp_path),
            "skip_tools": True,
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_exploit_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("exploit_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_severity_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_severity_calibration_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_calibration", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    assert "findings" in data


def test_severity_triage_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_triage", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    assert "findings" in data


def test_report_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("report_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)


def test_report_validation_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("report_validation", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    assert "hardeningFlags" in data
    assert "disputePrep" in data


def test_report_write_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("report_write", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert isinstance(data, dict)
    assert "findings" in data


# ── external server registry ──────────────────────────────────────────


def test_external_servers_registry_has_all_servers() -> None:
    names = {s["name"] for s in _EXTERNAL_SERVERS}
    expected = {
        "github", "etherscan", "fetch",
        "evm", "ddg", "alchemy", "tenderly",
        "dune", "sqlite-kb", "context7",
        # Tier 4 – Extended Coverage
        "sourcify", "blockscout", "openchain", "defillama", "forta", "gitlab",
        "thegraph", "coingecko",
        # Tier 5 – Domain-Specific Enrichment
        "solodit", "safe", "mev", "defender", "phalcon", "dedaub",
        "immunefi", "rekt", "chainlink", "stellar",
        # Tier 6 – Niche / Conditional
        "dexscreener", "geckoterminal", "1inch", "revokecash", "flashbots",
        "layerzeroscan", "wormholescan", "axelarscan", "tally",
        "pyth", "chronicle", "redstone", "l2beat",
        "starknet", "sui", "aptos", "cosmos", "solana", "chainalysis",
        # Tier 4 – token-safety + supply-chain (fetch-routed, free)
        "goplus", "depsdev",
    }
    assert names == expected


def test_external_servers_have_required_fields() -> None:
    required_keys = {"name", "tier", "package", "install", "envVars",
                     "phases", "feeds", "description",
                     "rateLimit", "fallbacks"}
    for srv in _EXTERNAL_SERVERS:
        missing = required_keys - set(srv.keys())
        assert not missing, f"{srv['name']} missing keys: {missing}"
        assert srv["tier"] in (1, 2, 3, 4, 5, 6)
        assert isinstance(srv["envVars"], list)
        assert isinstance(srv["phases"], list)
        assert isinstance(srv["feeds"], list)
        assert isinstance(srv["fallbacks"], list)
        if srv["rateLimit"] is not None:
            assert "requests" in srv["rateLimit"], f"{srv['name']} rateLimit missing 'requests'"
            assert "window" in srv["rateLimit"], f"{srv['name']} rateLimit missing 'window'"
            assert srv["rateLimit"]["window"] in ("second", "minute", "hour")


def test_list_external_servers_all() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("list_external_servers", {}),
    )
    loop.close()
    data = [json.loads(item.text) for item in result[0]]
    assert len(data) == 49


def test_list_external_servers_by_tier() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("list_external_servers", {"tier": 1}),
    )
    loop.close()
    data = [json.loads(item.text) for item in result[0]]
    assert len(data) == 3
    assert all(s["tier"] == 1 for s in data)


def test_external_servers_fallbacks_reference_valid_names() -> None:
    names = {s["name"] for s in _EXTERNAL_SERVERS}
    for srv in _EXTERNAL_SERVERS:
        for fb in srv["fallbacks"]:
            assert fb in names, f"{srv['name']} fallback '{fb}' not in registry"
            assert fb != srv["name"], f"{srv['name']} lists itself as fallback"


def test_external_servers_fetch_routed_have_endpoints() -> None:
    for srv in _EXTERNAL_SERVERS:
        if srv.get("routing") == "fetch":
            assert "fetchEndpoints" in srv, f"{srv['name']} fetch-routed but no fetchEndpoints"
            assert len(srv["fetchEndpoints"]) >= 2, f"{srv['name']} has only {len(srv['fetchEndpoints'])} endpoint(s)"


def test_check_external_server_env_unknown() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("check_external_server_env", {"name": "nonexistent"}),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert "error" in data


def test_check_external_server_env_no_key_needed() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("check_external_server_env", {"name": "fetch"}),
    )
    loop.close()
    data = json.loads(result[0].text)
    assert data["fetch"]["ready"] is True
    assert data["fetch"]["missing"] == []


def test_check_external_server_env_missing_key() -> None:
    with patch.dict("os.environ", {}, clear=True):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            mcp.call_tool("check_external_server_env", {"name": "etherscan"}),
        )
        loop.close()
        data = json.loads(result[0].text)
        assert data["etherscan"]["ready"] is False
        assert "ETHERSCAN_API_KEY" in data["etherscan"]["missing"]


def test_check_external_server_env_key_present() -> None:
    with patch.dict("os.environ", {"ETHERSCAN_API_KEY": "test-key"}):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            mcp.call_tool("check_external_server_env", {"name": "etherscan"}),
        )
        loop.close()
        data = json.loads(result[0].text)
        assert data["etherscan"]["ready"] is True
        assert data["etherscan"]["missing"] == []


def test_list_artifacts_tool(tmp_path: Path) -> None:
    import audit_core.mcp_server as mod
    old = mod._resource_root
    mod._resource_root = tmp_path
    try:
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            mcp.call_tool("list_artifacts", {}),
        )
        loop.close()
        data = json.loads(result[0].text)
        assert "artifacts" in data
        assert len(data["artifacts"]) == 107
        # All should show exists=False on empty dir
        assert all(a["exists"] is False for a in data["artifacts"])
        # Check structure
        first = data["artifacts"][0]
        assert "uri" in first
        assert "phase" in first
        assert "description" in first
        assert first["uri"].startswith("audit://")
    finally:
        mod._resource_root = old
