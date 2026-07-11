"""Tests for Phase 10B — Semi-Automated Monitoring Scaffolding (#540)."""

from __future__ import annotations

from audit_core.models import MonitorScaffold, ReAuditWorkflow
from audit_core.phases.p10_monitoring.automated_monitoring import (
    run_automated_monitoring,
)
from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
    _monitor_expression,
    _sentinel_targets,
    defender_sentinel_config,
    reaudit_workflow_yaml,
    run_semi_automated_monitoring,
)


def test_sentinel_targets_from_scope_chains():
    # #1242: real 0x addresses + network from scope.chains, not file paths.
    scope = {"chains": [
        {"name": "arbitrum", "chainId": 42161,
         "addresses": {"Vault": "0xabc0000000000000000000000000000000000001"}},
    ]}
    addresses, network = _sentinel_targets(scope, {})
    assert addresses == ["0xabc0000000000000000000000000000000000001"]
    assert network == "arbitrum"


def test_sentinel_config_placeholder_when_no_addresses():
    # No known addresses → keep the placeholder and default network, never a
    # Solidity file path.
    addresses, network = _sentinel_targets({"inScope": ["src/Vault.sol"]}, {})
    assert addresses == []
    cfg = defender_sentinel_config({"id": "M1"}, addresses, network)
    assert cfg["addresses"] == ["0xYOUR_CONTRACT"]
    assert cfg["network"] == "mainnet"
    assert "src/Vault.sol" not in cfg["addresses"]


def test_monitor_expression_from_trigger():
    # #1249: the watcher comment comes from the monitor's own trigger, not a
    # positionally-paired invariant list (which mis-aligns past the first 5).
    assert _monitor_expression(
        {"trigger": "invariant broken on-chain: totalAssets == sum(bal)"}
    ) == "totalAssets == sum(bal)"
    # A remediation-rec invariant monitor keeps its trigger text verbatim.
    assert _monitor_expression(
        {"trigger": "reserve ratio stays >= 100%"}
    ) == "reserve ratio stays >= 100%"


def _plan(tmp_path):
    return run_automated_monitoring(
        tmp_path,
        actors={"actors": [
            {"name": "Owner", "trustLevel": "privileged", "powers": ["pause"]},
        ]},
        value_flow={"valueCustody": {"direct": ["V.sol"]},
                    "oracleRisks": {"twapShortWindows": ["P.sol"]}},
        invariants={"accounting": [{"description": "x == y"}]},
        scope={"inScope": ["src/V.sol"]},
    ).to_dict()


def test_emits_all_scaffold_types(tmp_path):
    monitoring = _plan(tmp_path)
    scaffolds, workflow = run_semi_automated_monitoring(
        tmp_path, monitoring,
        invariants={"accounting": [{"description": "x == y"}]},
        output_dir=tmp_path,
    )
    types = {s.type for s in scaffolds}
    assert "forta-detector" in types      # value-movement + oracle
    assert "defender-sentinel" in types   # privileged-action
    assert "invariant-watcher" in types
    assert "tenderly-alert" in types
    assert "reaudit-ci" in types
    assert isinstance(workflow, ReAuditWorkflow)
    assert all(isinstance(s, MonitorScaffold) for s in scaffolds)


def test_writes_real_files(tmp_path):
    monitoring = _plan(tmp_path)
    scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, monitoring, output_dir=tmp_path,
    )
    scaffold_dir = tmp_path / "scaffolds"
    assert scaffold_dir.is_dir()
    for s in scaffolds:
        # recorded path is relative to the phase dir
        assert s.path.startswith("scaffolds/")
        assert (tmp_path / s.path).is_file()


def test_reaudit_workflow_wires_diff_triggers():
    yaml = reaudit_workflow_yaml(
        ["src/V.sol"],
        [{"trigger": "upgrade", "action": "diff-aware-audit"}],
    )
    assert "diff-aware-audit" in yaml
    assert "src/V.sol" in yaml
    assert "cron" in yaml


def test_no_output_dir_records_paths(tmp_path):
    monitoring = _plan(tmp_path)
    scaffolds, _ = run_semi_automated_monitoring(tmp_path, monitoring)
    # Paths recorded even when nothing written.
    assert scaffolds
    assert not (tmp_path / "scaffolds").exists()


def test_empty_plan_still_emits_ci_and_tenderly(tmp_path):
    scaffolds, workflow = run_semi_automated_monitoring(
        tmp_path, {}, output_dir=tmp_path,
    )
    types = {s.type for s in scaffolds}
    assert "reaudit-ci" in types
    assert "tenderly-alert" in types  # default failed-tx rule
