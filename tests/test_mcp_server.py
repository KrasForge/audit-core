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
from audit_core.output_location import default_output_dir


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── helper tests ───────────────────────────────────────────────────────


def test_resolve_defaults(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    r, o = _resolve(str(repo), None)
    assert r == repo
    # The default now lives OUTSIDE the repo, so no producer that walks the
    # target can reach audit-core's own output. (#3509)
    assert o == default_output_dir(repo)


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
        "bugbench",
        # The framework-repair recorder every agent may call, so a mid-run fix
        # to audit-core itself lands on the record. (#3644-era tool-debugger)
        "record_tool_defect",
        # The fan-out recorder: which of a phase's specialist lanes were
        # dispatched, and which the lead covered itself. (#3697)
        "record_specialist",
        "validate", "export_sarif", "review_diff", "load_config", "run_pipeline",
        "engagement_source",
        "pack_verify",
        "engagement_mode",
        "attribution",
        "scope_recon", "provenance_check", "target_profile",
        "effort_estimate", "deployment_set", "sbom",
        "engagement_terms", "build_targets", "intake",
        # The declarative layer, wired (#3367): the backend-equivalence
        # pre-flight (#2078).
        "rule_equivalence",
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
        "storage_slot_map",
        "erc_compliance",
        "bytecode_arch_viz",
        "graph_analysis",
        "return_value_assumptions", "token_compatibility_matrix",
        "read_only_reentrancy", "permit2_scan", "integration_packs_scan",
        "composability_scan",
        "trust_boundaries", "attack_scenarios", "threat_tooling",
        # The three p2 ASP optimizers, wired (#3376/#3377/#3378).
        "mitigation_cutset", "privilege_minimization", "review_allocation",
        "spec_reconstruction",
        "adversary_hypotheses", "expected_policies",
        # 4C: the invariant-expression author cycle p4 never had (#3705)
        "prepare_untested_invariant_expressions",
        "apply_untested_invariant_expressions",
        "prepare_invariant_repairs",
        "apply_invariant_repairs",
        "message_catalog", "cross_instance_invariants",
        "review_planning",
        "checklist",
        "boundary_analysis", "environment_audit", "threat_outputs",
        "vm_semantic_diff",
        "state_machine_analysis",
        # The design-level model-checking track, wired at p2 (#3362).
        "design_model_check",
        "message_lifecycle_analysis",
        "config_interaction_analysis",
        "oapp_integration_misuse_analysis",
        "cross_chain_code_scan",
        "assumption_liveness_analysis",
        "scenario_harness_generator",
        "standard_static_analyzers", "custom_pattern_matching",
        "bytecode_evm_analysis", "mythril_analysis", "circomspect_analysis",
        "viz_arch_extraction",
        "rounding_scan", "reentrancy",
        "oracle_scan", "arithmetic_scan", "interval_scan", "access_scan", "proxy_scan",
        # Registered in #3301 — sound-analysis passes that had no CLI subcommand
        # and no MCP tool, so they were unreachable rather than opt-in.
        "conservation_scan", "effect_scan",
        "dos_scan", "mev_scan", "slippage_scan", "lowlevel_scan", "randomness_scan",
        "vrf_scan", "vault_scan",
        "governance_scan", "bridge_scan", "gas_scan", "validation_scan", "nft_scan",
        "emergency_scan", "pragma_scan", "ethvalue_scan", "storage_scan",
        "storage_copy_scan",
        "slot_alias_scan",
        "stuck_value_scan", "spec_conformance_scan",
        "encoding_scan", "erc20_scan", "balance_scan", "gasparam_scan",
        "unicode_scan", "oracle_guard_scan", "account_compat_scan",
        "identifier_scan", "context_hazard_scan",
        "hook_scan", "eip7702_scan", "aa_scan", "async_vault_scan",
        "restaking_scan", "intent_scan", "modular_account_scan",
        "tba_scan", "account_sig_scan", "xerc20_scan", "aa_ext_scan",
        "erc3009_scan", "erc2771_scan", "erc777_scan",
        "safe_module_scan", "permit_scan",
        "token_standard_scan",
        "checkpoint_scan", "transient_scan", "blob_scan",
        "attested_settlement_scan",
        "precompile_crypto_scan", "fiat_shamir_scan", "circom_scan", "selfdestruct_scan",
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
        # SolQL-lite (#2067) and the missing-mechanism family (#2071), the two
        # declarative detector producers wired in #3367.
        "solql_query", "negative_space",
        "known_exploit_matching", "coverage_analysis",
        "review_prep", "surface_sweep", "review_workspace",
        "add_finding", "add_suspicious_site",
        "promote_to_exploit_candidate", "add_untested_invariant",
        "test_prep", "test_workspace", "derive_invariants", "consolidate_invariants",
        # The design-to-code temporal lowering (#3355).
        "temporal_invariants",
        "invariant_suite", "invariant_discharge",
        "interface_contracts", "bridge_contracts",

        "differential_harness",
        # Registered by the p5 sample-supplier cluster (#3371) and never added
        # here, so this test asserted 249 against a live 250 the moment that
        # cluster landed. The count assertion below is what catches a tool the
        # list forgot, which only works if the list is corrected rather than the
        # count.
        # A union merge kept the tool and dropped its name from this list, so
        # `len(tools) == len(expected)` was one short from the day #3371 landed.
        # Registered by #3371 and never added here, so the registry carried a
        # tool this list did not know about and the length check failed.
        "reference_differential",
        "metamorphic",
        "scenario_seeds",
        "two_instance_harness",
        "halmos_check",
        "certora_prep",
        "scribble_arm",
        "smtcheck",
        "formal_verify",
        "mutation_test",
        "invariant_kill_rate",
        "gas_dos_test",
        "incentive_sim",
        "fork_test",
        "async_composition",
        "lifecycle_review",
        "business_logic_review",
        "lane_briefing",
        "lane_convergence",
        "merge_lane_shards",
        "test_results",
        "exploit_prep", "exploit_validation", "validated_findings",
        "economic_modeling", "chora_sweep", "exploit_chains", "optimal_exploit_chains",
        "economic_optimum",
        "profitability_ledger",
        # The Pareto frontier over the exploit set (#3367, #2095).
        "exploit_frontier",
        # Budgeted monitor placement (#3367, #2092).
        "monitor_placement",
        # Concolic seeds past the coverage wall (#3367, #2112).
        "concolic_seeds",
        # Mechanical remediation patches (#3367, #2098).
        "autofix_patch",
        # The monotonicity domain (#3367, #3101).
        "monotonicity",
        "economic_attack_paths",
        "prepare_author_fields",
        "apply_author_field_proposals",
        "prepare_finding_proposals",
        "apply_finding_proposals",
        "prepare_invariant_expressions",
        "apply_invariant_expressions",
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
        "report_prep", "report_validation", "report_write", "bug_reports",
        "disclosure",
        "remediation_check", "remediation_review", "remediation_finalize",
        "monitoring_setup", "monitor_scaffold", "monitor_finalize",
        # the monitor-lowering track, wired (#3367)
        "invariant_monitor", "exploit_monitor", "monitor_compile",
        "coverage_dashboard", "reaudit_delta",
        "scope_conflicts", "scope_signoff",
        "list_artifacts",
        "list_external_servers", "check_external_server_env",
        "tools_report",
        # phase-gating control tools (audit_core.mcp_phases)
        "list_tool_groups", "set_phase", "set_verbosity",
        # phase-order gate (audit_core.phase_closure) — core, so a blocked
        # phase can always be diagnosed and closed out from inside it.
        "phase_status", "phase_waive",
        # release benchmark, runner and reviewer inbox (AUDIT-212)
        "token_usage", "release_benchmark", "runner_doctor", "reviewer_cards",
        "reviewer_decisions",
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
    # The three p2 ASP optimizers, wired (#3376/#3377/#3378).
    assert "mitigation-cutset.json" in _ARTIFACT_MAP
    assert "privilege-minimization.json" in _ARTIFACT_MAP
    assert "review-allocation.json" in _ARTIFACT_MAP
    assert "design-model-check.json" in _ARTIFACT_MAP
    assert "temporal-invariants.json" in _ARTIFACT_MAP
    assert "interface-contracts.json" in _ARTIFACT_MAP
    assert "bridge-interface-contracts.json" in _ARTIFACT_MAP
    # The p10 monitor-lowering track, wired (#3367).
    assert "monitor-patterns.json" in _ARTIFACT_MAP
    assert "compiled-monitors.json" in _ARTIFACT_MAP
    # The declarative layer, wired (#3367).
    assert "solql.json" in _ARTIFACT_MAP
    assert "negative-space.json" in _ARTIFACT_MAP
    assert "rule-equivalence.json" in _ARTIFACT_MAP
    # ONE count assertion, at the end. Two merges each left their own behind, so
    # the test asserted 114 and then 113 over the same dict -- the second was
    # dead the moment the first passed, and either could go stale unnoticed.
    # ONE count assertion, at the end. Three separate merges each left their
    # own behind — 113, 114, 119, 121, 122 — and every one after the first was
    # dead the moment the first passed, so any of them could go stale without
    # CI noticing, and a stranded one mid-list stopped the membership checks
    # below it from running at all.
    # The p4 single-writer shard merge (#3330) and the p5 kill-rate of the
    # generated invariants (#3372). Both are declared here so their `audit://`
    # URI resolves: terse mode is this repo's default, so an artefact absent
    # from the map is one whose finding-level detail is unreachable over MCP.
    assert "lane-shard-merge.json" in _ARTIFACT_MAP
    assert "invariant-kill-rate.json" in _ARTIFACT_MAP
    # The end-of-phase-3 consolidation, unregistered because it had no producer
    # to register: `run_phase3_synthesis` was called from nowhere, so the
    # risk-ordered queue p4C works from was both absent from disk and
    # unreachable by URI. (#3482)
    assert "phase3-synthesis.json" in _ARTIFACT_MAP
    # The gas deliverable, which `report_write` writes alongside `report.json`
    # whenever the audit graded anything `Gas`. Code4rena and CodeHawks award
    # and judge the gas pot separately, so it is a submission of its own rather
    # than rows in the findings table. (#3674)
    assert "gas-optimizations.json" in _ARTIFACT_MAP
    assert len(_ARTIFACT_MAP) == 133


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
    text = result.content[0].text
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
    data = json.loads(result.content[0].text)
    assert data["target"]["framework"] == "foundry"
    assert len(data["inScope"]) >= 1
    # Also wrote to disk
    out_path = default_output_dir(tmp_path) / "p0_scoping" / "scope.json"
    assert out_path.exists()


def test_scope_recon_tool_degrades_on_a_repo_that_is_not_cloned_yet(
        tmp_path: Path) -> None:
    # The realistic first call of an agent-driven run points scope_recon at a
    # clone path before the clone lands. `detect_previous_audits` called
    # `repo.iterdir()` unguarded and `_resolve` — unlike the CLI's
    # `repo.is_dir()` gate — never validated, so the tool surfaced an opaque
    # `[Errno 2] No such file or directory` from deep inside Phase 0.1. Both
    # halves are now pinned: `_resolve` names the actual problem, and the phase
    # function itself degrades rather than raising. (#2994)
    from audit_core.phases.p0_scoping.scope_recon import run_scope_recon

    loop = asyncio.new_event_loop()
    with pytest.raises(Exception, match="repo is not a directory"):
        loop.run_until_complete(
            mcp.call_tool("scope_recon", {
                "repo": str(tmp_path / "not-cloned-yet"),
                "output_dir": str(tmp_path / "out"),
                "skip_tools": True,
            }),
        )
    loop.close()

    scope = run_scope_recon(tmp_path / "not-cloned-yet", skip_tools=True)
    assert scope.inScope == []
    assert scope.previousAudits == []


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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
    assert "findings" in data
    assert (default_output_dir(tmp_path) / "p7_severity_triage"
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
    data = json.loads(result.content[0].text)
    assert len(data["transferSites"]) >= 1
    out_path = (default_output_dir(tmp_path) / "p4_manual_review"
                / "review-prep.json")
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
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)
    out_path = (default_output_dir(tmp_path) / "p4_manual_review"
                / "review-workspace.json")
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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)


def test_triage_workflow_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("triage_workflow", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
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
    out_path = default_output_dir(tmp_path) / "p8_reporting" / "coverage.json"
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
        default_output_dir(tmp_path) / "p10_monitoring" / "reaudit-delta.json"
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
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)


def test_exploit_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("exploit_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)


def test_severity_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)


def test_severity_calibration_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_calibration", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)
    assert "findings" in data


def test_severity_triage_tool(tmp_path: Path) -> None:
    """Phase 7C refuses an unfinished upstream rather than returning an empty table.

    This asserted ``"findings" in data`` against a bare tmp_path, i.e. it pinned
    the behaviour where severity triage ran on a phase 6 that never happened and
    reported a clean, empty severity table. It is now a refusal naming each
    missing artifact and the command that produces it. (#3301)
    """
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("severity_triage", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)
    assert data["error"] == "unmet preconditions for severity_triage"
    assert "p6_exploit_development/validated-findings.json" in data["missingUpstream"]
    assert "findings" not in data


def test_report_prep_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("report_prep", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert isinstance(data, dict)


def test_report_validation_tool(tmp_path: Path) -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("report_validation", {
            "repo": str(tmp_path),
        }),
    )
    loop.close()
    data = json.loads(result.content[0].text)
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
    data = json.loads(result.content[0].text)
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
    data = [json.loads(item.text) for item in result.content]
    assert len(data) == 49


def test_list_external_servers_by_tier() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("list_external_servers", {"tier": 1}),
    )
    loop.close()
    data = [json.loads(item.text) for item in result.content]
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
    data = json.loads(result.content[0].text)
    assert "error" in data


def test_check_external_server_env_no_key_needed() -> None:
    loop = asyncio.new_event_loop()
    result = loop.run_until_complete(
        mcp.call_tool("check_external_server_env", {"name": "fetch"}),
    )
    loop.close()
    data = json.loads(result.content[0].text)
    assert data["fetch"]["ready"] is True
    assert data["fetch"]["missing"] == []


def test_check_external_server_env_missing_key() -> None:
    with patch.dict("os.environ", {}, clear=True):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            mcp.call_tool("check_external_server_env", {"name": "etherscan"}),
        )
        loop.close()
        data = json.loads(result.content[0].text)
        assert data["etherscan"]["ready"] is False
        assert "ETHERSCAN_API_KEY" in data["etherscan"]["missing"]


def test_check_external_server_env_key_present() -> None:
    with patch.dict("os.environ", {"ETHERSCAN_API_KEY": "test-key"}):
        loop = asyncio.new_event_loop()
        result = loop.run_until_complete(
            mcp.call_tool("check_external_server_env", {"name": "etherscan"}),
        )
        loop.close()
        data = json.loads(result.content[0].text)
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
        data = json.loads(result.content[0].text)
        assert "artifacts" in data
        # Against the live map, not a second hardcoded copy of the same number.
        assert len(data["artifacts"]) == len(_ARTIFACT_MAP)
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


# ── p4 MCP shell defects (#2378 / #2380 / #2382 / #2433 / #2437 / #2440) ─────


@pytest.fixture
def server_gating_reset():
    """Restore the full tool surface after a test that calls ``set_phase``."""
    import audit_core.mcp_server as mod

    yield mod
    mod._active_groups = None
    mod._apply_gating()


def test_read_artifact_resolves_under_the_sessions_actual_output_root(
    tmp_path: Path,
) -> None:
    # `read_artifact` only knew the start-up resource root (`audit-output`
    # relative to the server's own cwd under the shipped .mcp.json) plus a cache
    # of files a *tool* wrote, so an artifact `run_pipeline` or the CLI produced
    # under `<repo>/audit-output` returned "artifact not found" for every target
    # outside that cwd — the terse workflow's "read the full artifact via its
    # resource" is then dead for the whole upstream half of the audit. (#2378)
    import audit_core.mcp_server as mod

    repo = tmp_path / "target"
    repo.mkdir()
    scope = {"scope": {"nsloc": 42}}
    _write(repo / "audit-output" / "p0_scoping" / "scope.json", json.dumps(scope))

    old_root, old_last = mod._resource_root, mod._last_output_root
    old_paths = dict(mod._ARTIFACT_PATHS)
    try:
        mod._resource_root = tmp_path / "elsewhere"
        mod._ARTIFACT_PATHS.clear()
        mod._last_output_root = None
        assert "not found" in json.loads(read_artifact("scope.json"))["error"]
        # A tool run against this repo teaches the server where the audit lives.
        asyncio.run(_write_and_return(
            repo / "audit-output" / "p4_manual_review" / "findings.json",
            {"findings": [], "notes": ""},
        ))
        assert json.loads(read_artifact("scope.json")) == scope
    finally:
        mod._resource_root, mod._last_output_root = old_root, old_last
        mod._ARTIFACT_PATHS.clear()
        mod._ARTIFACT_PATHS.update(old_paths)


def test_terse_artifact_hint_is_an_absolute_path(tmp_path: Path) -> None:
    # The terse envelope's `artifact` was a rootless `<phase-dir>/<name>`
    # fragment, which an agent auditing a repo outside the server's cwd can
    # neither open nor reconstruct — the other terse call sites already hand
    # back an absolute path. (#2378)
    import audit_core.mcp_server as mod

    path = tmp_path / "audit-output" / "p4_manual_review" / "findings.json"
    old_terse = mod._terse
    try:
        mod._terse = True
        result = asyncio.run(_write_and_return(path, {"findings": [], "notes": ""}))
    finally:
        mod._terse = old_terse
    assert result["artifact"] == str(path)
    assert result["resource"] == "audit://findings.json"


def test_add_finding_does_not_truncate_findings_json_in_place(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    # `manual_findings._save` persists findings.json with temp+fsync+os.replace
    # precisely because it is the auditor's work product; the 4C shell then read
    # it back and wrote the same bytes out with `Path.write_text`, downgrading
    # that to a truncating in-place write. A crash in the window leaves an empty
    # findings.json, which reads as "no findings". (#2380)
    import audit_core.mcp_server as mod

    p4 = tmp_path / "audit-output" / "p4_manual_review"
    _write(p4 / "findings.json", json.dumps(
        {"findings": [{"id": "F-001", "title": "T", "lineage": ["p3"]}],
         "notes": "", "auditor": "alice"}))

    truncated: list[str] = []
    original = Path.write_text

    def _spy(self: Path, *args: object, **kwargs: object) -> int:
        truncated.append(self.name)
        return original(self, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(Path, "write_text", _spy)
    asyncio.run(mod.add_finding(
        repo=str(tmp_path), title="T2", severity="low", description="d2"))
    monkeypatch.undo()

    assert "findings.json" not in truncated, (
        f"findings.json was re-written in place: {truncated}")
    data = json.loads((p4 / "findings.json").read_text())
    assert data["auditor"] == "alice"
    assert len(data["findings"]) == 2


def test_test_workspace_threads_p4_suspicious_sites_into_fuzz_targets(
    tmp_path: Path,
) -> None:
    # The MCP test_workspace never loaded p4_manual_review/suspicious-sites.json,
    # so the S4_2 → S5 edge was cut: every unconfirmed site manual review could
    # not settle was dropped and the 5B.2 campaign ran with an empty target
    # list — a clean-looking fuzz run over nothing. The CLI twin passes them from
    # the identical artifacts. (#2382)
    import audit_core.mcp_server as mod

    _write(tmp_path / "src" / "Vault.sol",
           "contract Vault { function withdraw() external {} }")
    _write(tmp_path / "audit-output" / "p4_manual_review" / "suspicious-sites.json",
           json.dumps({"sites": [{"file": "src/Vault.sol", "function": "withdraw",
                                  "reason": "unsettled"}]}))

    old_terse = mod._terse
    try:
        mod._terse = False
        data = asyncio.run(mod.test_workspace(repo=str(tmp_path), skip_tools=True))
    finally:
        mod._terse = old_terse
    targets = [t for c in data["fuzzCampaigns"] for t in c.get("targets", [])]
    assert "src/Vault.sol" in targets, f"suspicious site dropped: {data['fuzzCampaigns']}"


def test_apply_finding_proposals_accepts_the_documented_proposal_shapes(
    tmp_path: Path,
) -> None:
    # `proposals` was typed `list`, so pydantic rejected a bare proposal object
    # and the `{"proposals": [...]}` wrapper with a ToolError before
    # `_normalise_proposals` — which handles all three shapes plus the
    # "nothing found" sentinel — ever ran. The tolerance was reachable only from
    # the CLI. (#1924, #2433)
    for name, payload, expected in (
        ("bare-dict", {"title": "Reentrancy", "description": "d",
                       "file": "V.sol", "line": 3}, 1),
        ("wrapper", {"proposals": [{"title": "Rounding", "description": "d"}]}, 1),
        ("bare-list", [{"title": "Oracle", "description": "d"}], 1),
        # A dict with no title and no description is a "nothing found" sentinel,
        # not a finding — it must not materialise as a blank proposed finding.
        ("sentinel", {"lane": "access-control", "notes": "nothing found"}, 0),
    ):
        repo = tmp_path / name
        repo.mkdir()
        p4 = tmp_path / f"{name}-out" / "p4_manual_review"
        p4.mkdir(parents=True)
        (p4 / "finding-proposal-tasks.json").write_text("{}")
        data = _call_tool("apply_finding_proposals",
                          {"repo": str(repo), "proposals": payload,
                           "output_dir": str(p4.parent)})
        assert "error" not in data, f"{name}: {data}"
        assert data["addedCount"] == expected, f"{name}: {data}"


def test_phase9_findings_fallback_is_content_based(tmp_path: Path) -> None:
    # A p4 findings.json that exists but holds no findings is an *empty* fix
    # set, not a missing one — `apply_finding_proposals([])` writes exactly that
    # shape. Falling back to p7 only on absence (what the CLI's first-existing-
    # path loader does) makes the same audit-output yield a different
    # remediation verdict per entrypoint, so the rule lives in one named
    # helper. (#2437)
    from audit_core.mcp_server import _load_findings_with_fallback

    out = tmp_path / "audit-output"
    _write(out / "p4_manual_review" / "findings.json",
           json.dumps({"findings": [], "notes": ""}))
    _write(out / "p7_severity_triage" / "triaged-findings.json",
           json.dumps({"findings": [{"id": "F-1", "title": "real bug"}]}))
    assert [f["id"] for f in _load_findings_with_fallback(out)["findings"]] == ["F-1"]

    # A p4 file with real findings still wins over p7.
    _write(out / "p4_manual_review" / "findings.json",
           json.dumps({"findings": [{"id": "F-9", "title": "manual"}], "notes": ""}))
    assert [f["id"] for f in _load_findings_with_fallback(out)["findings"]] == ["F-9"]


def test_set_phase_rejects_an_unknown_selector(server_gating_reset: object) -> None:
    # set_phase accepted any token verbatim and gating keeps only matching
    # groups, so a typo or a plausible-but-wrong id ('p4-review', '4') collapsed
    # the surface to the always-on core tools while reporting success — the
    # agent then reads "this phase has no tools" and skips the phase. (#2440)
    import audit_core.mcp_server as mod

    ok = asyncio.run(mod.set_phase("p4"))
    assert ok["activeGroups"] == ["p4"]
    gated_count = ok["visibleToolCount"]

    for bogus in ("p4-review", "4", "p11"):
        res = asyncio.run(mod.set_phase(bogus))
        assert res["unknownGroups"] == [bogus], res
        assert "error" in res
        assert "p4" in res["knownGroups"]
        # The active surface is left exactly as it was.
        assert res["activeGroups"] == ["p4"]
        assert res["visibleToolCount"] == gated_count
        assert mod._active_groups == {"p4"}


def test_set_phase_case_normalises_a_phase_selector(
    server_gating_reset: object,
) -> None:
    # 'P4' matched no group at all, so it silently hid every phase-4 tool. (#2440)
    import audit_core.mcp_server as mod

    expected = asyncio.run(mod.set_phase("p4"))["visibleToolCount"]
    upper = asyncio.run(mod.set_phase("P4"))
    assert upper["activeGroups"] == ["p4"]
    assert upper["visibleToolCount"] == expected


def test_startup_phase_selector_drops_unknown_tokens(capsys: object) -> None:
    # The same silent collapse via --phase / AUDIT_CORE_MCP_PHASES would last
    # the whole session; an unknown token must be reported, not obeyed. (#2440)
    from audit_core.mcp_server import _resolve_phase_selector

    assert _resolve_phase_selector(None) == (None, [])
    assert _resolve_phase_selector("all") == (None, [])
    assert _resolve_phase_selector("p1,p2") == ({"p1", "p2"}, [])
    assert _resolve_phase_selector("p3-scan") == ({"p3-scan"}, [])
    assert _resolve_phase_selector("p3-scan:erc") == ({"p3-scan:erc"}, [])
    assert _resolve_phase_selector("p2,nope") == ({"p2"}, ["nope"])


def test_phase9_tools_all_reach_the_content_based_fallback(tmp_path: Path) -> None:
    # The content-based rule lives in one helper, but nothing held the three p9
    # tools to it: reverting any single call site to a bare `_upstream(o,
    # "p4_manual_review", "findings.json")` restores the presence-based read for
    # that tool alone, so 9A, 9B and 9C would then disagree about the fix set
    # *within one run* — remediation-check verifying the p7 findings while
    # remediation-finalize signs off on an empty set. Pin all three. (#2437)
    import audit_core.mcp_server as mod
    from audit_core.phases.p9_remediation import (
        automated_remediation,
        manual_remediation,
        semi_automated_remediation,
    )

    repo = tmp_path / "repo"
    repo.mkdir()
    out = repo / "audit-output"
    _write(out / "p4_manual_review" / "findings.json",
           json.dumps({"findings": [], "notes": ""}))
    _write(out / "p7_severity_triage" / "triaged-findings.json",
           json.dumps({"findings": [{"id": "F-1", "title": "real bug"}]}))

    seen: dict[str, list[str]] = {}

    class _Stub:
        def to_dict(self) -> dict:
            return {}

    def _spy(name: str, positional: int | None):
        def _fn(*args: object, **kwargs: object) -> _Stub:
            findings = kwargs.get("findings")
            if findings is None and positional is not None:
                findings = args[positional]
            seen[name] = [f["id"] for f in (findings or {}).get("findings", [])]
            return _Stub()
        return _fn

    with patch.object(automated_remediation, "run_automated_remediation",
                      _spy("9A", 1)), \
         patch.object(semi_automated_remediation,
                      "run_semi_automated_remediation", _spy("9B", None)), \
         patch.object(manual_remediation, "run_manual_remediation",
                      _spy("9C", None)):
        asyncio.run(mod.remediation_check(repo=str(repo), skip_tools=True))
        asyncio.run(mod.remediation_review(repo=str(repo), skip_tools=True))
        asyncio.run(mod.remediation_finalize(repo=str(repo)))

    assert seen == {"9A": ["F-1"], "9B": ["F-1"], "9C": ["F-1"]}
