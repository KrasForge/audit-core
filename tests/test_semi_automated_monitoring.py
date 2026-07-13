"""Tests for Phase 10B — Semi-Automated Monitoring Scaffolding (#540)."""

from __future__ import annotations

from audit_core.models import MonitorScaffold, ReAuditWorkflow
from audit_core.phases.p10_monitoring.automated_monitoring import (
    run_automated_monitoring,
)
from audit_core.phases.p10_monitoring.semi_automated_monitoring import (
    _forta_severity,
    _monitor_expression,
    _sentinel_targets,
    defender_sentinel_config,
    forta_value_movement_agent,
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


def test_scaffolds_are_redacted(tmp_path):
    # #1720: monitor text is finding-derived and can quote a secret from source
    # (a hardcoded key, an RPC URL with an embedded key). The generated scaffold
    # is an outward-facing deliverable the operator commits/ships, so the guard
    # that scrubs the report and SARIF must also scrub every scaffold on disk.
    secret = "0x" + "ab12cd34" * 8  # 64-hex private-key shape
    monitoring = {"monitoringPlan": {"monitors": [
        {"id": "M1", "type": "known-finding", "severity": "high",
         "trigger": f"live variant of H-01: signer key {secret} hardcoded"},
    ]}}
    scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, monitoring, output_dir=tmp_path,
    )
    kf = next(s for s in scaffolds if s.sourceMonitorId == "M1")
    written = (tmp_path / kf.path).read_text()
    assert secret not in written          # secret scrubbed
    assert "[REDACTED]" in written        # ... and masked in place
    assert "H-01" in written              # non-secret context survives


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


def test_forta_stub_severity_tracks_monitor(tmp_path):
    # #1251: the emitted Forta stub reflects monitor.severity, not a hardcoded High.
    assert _forta_severity({"severity": "critical"}) == "Critical"
    assert _forta_severity({"severity": "medium"}) == "Medium"
    assert _forta_severity({"severity": ""}) == "High"      # blank keeps prior default
    assert _forta_severity({"severity": "bogus"}) == "High"  # unknown → default
    # A critical value-movement monitor no longer understates to High in the stub.
    stub = forta_value_movement_agent({"id": "M1", "severity": "critical"})
    assert "FindingSeverity.Critical" in stub
    assert "FindingSeverity.High" not in stub


def test_upgrade_monitor_produces_scaffold(tmp_path):
    # #1243: an upgrade-type monitor emits a Defender Sentinel scaffold (watching
    # the EIP-1967 upgrade events) instead of being silently skipped.
    monitoring = {"monitoringPlan": {"monitors": [
        {"id": "M1", "type": "upgrade", "trigger": "proxy impl changed",
         "severity": "high"},
    ]}}
    scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, monitoring, output_dir=tmp_path,
    )
    upgrade = [s for s in scaffolds if s.sourceMonitorId == "M1"]
    assert len(upgrade) == 1
    assert upgrade[0].type == "defender-sentinel"
    written = (tmp_path / upgrade[0].path).read_text()
    assert "Upgraded(address)" in written


def test_10a_emits_upgrade_monitor_for_upgradeable_proxy(tmp_path):
    # #1243: 10A derives an upgrade monitor when the fingerprint reports a proxy,
    # so the 10B scaffold branch is reached end-to-end (not just latent).
    mon = run_automated_monitoring(
        tmp_path, fingerprint={"upgradeModel": "UUPS"},
    )
    types = {m.type for m in mon.monitoringPlan.monitors}
    assert "upgrade" in types


def test_10a_no_upgrade_monitor_when_not_upgradeable(tmp_path):
    # upgradeModel "none"/absent → no upgrade monitor fabricated.
    for fp in ({}, {"upgradeModel": "none"}, {"upgradeModel": ""}):
        mon = run_automated_monitoring(tmp_path, fingerprint=fp)
        assert "upgrade" not in {m.type for m in mon.monitoringPlan.monitors}


def test_known_finding_monitor_produces_watcher_scaffold(tmp_path):
    # #1241: a 10A known-finding monitor (derived from report.json findings[])
    # is materialised into a runnable live-variant watcher scaffold by 10B, so
    # the threaded report is consumed end-to-end rather than left inert.
    monitoring = {"monitoringPlan": {"monitors": [
        {"id": "M9", "type": "known-finding", "severity": "high",
         "trigger": "live variant of known finding: H-02 (reentrancy)"},
    ]}}
    scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, monitoring, output_dir=tmp_path,
    )
    kf = [s for s in scaffolds if s.sourceMonitorId == "M9"]
    assert len(kf) == 1
    assert kf[0].type == "known-finding-watcher"
    written = (tmp_path / kf[0].path).read_text()
    assert "FindingSeverity.High" in written
    assert "H-02" in written


def test_report_findings_flow_10a_to_10b_scaffold(tmp_path):
    # #1241: end-to-end — a present report.json seeds a known-finding monitor in
    # 10A that 10B turns into a watcher scaffold; an absent report is a no-op.
    report = {"findings": [
        {"id": "C-01", "title": "oracle manipulation", "severity": "critical"},
    ]}
    plan = run_automated_monitoring(tmp_path, report=report).to_dict()
    scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, plan, report=report, output_dir=tmp_path,
    )
    assert any(s.type == "known-finding-watcher" for s in scaffolds)

    empty_plan = run_automated_monitoring(tmp_path).to_dict()
    empty_scaffolds, _ = run_semi_automated_monitoring(
        tmp_path, empty_plan, output_dir=tmp_path,
    )
    assert not any(s.type == "known-finding-watcher" for s in empty_scaffolds)
