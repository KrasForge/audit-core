"""Tests for Phase 10C — Manual Monitoring Finalisation (#540)."""

from __future__ import annotations

from audit_core.models import Monitoring
from audit_core.phases.p10_monitoring.automated_monitoring import (
    run_automated_monitoring,
)
from audit_core.phases.p10_monitoring.manual_monitoring import (
    calibrate_thresholds,
    run_manual_monitoring,
)


def _plan(tmp_path):
    return run_automated_monitoring(
        tmp_path,
        actors={"actors": [
            {"name": "Owner", "trustLevel": "privileged", "powers": ["pause"]},
        ]},
        value_flow={"oracleRisks": {"twapShortWindows": ["P.sol"]}},
        scope={"inScope": ["src/V.sol"]},
    ).to_dict()


def test_calibrate_thresholds_replaces_placeholder():
    from audit_core.models import Monitor
    monitors = [Monitor(id="M1", type="oracle-deviation",
                        threshold="deviation > X% or staleness > heartbeat")]
    changed = calibrate_thresholds(monitors)
    assert changed == 1
    assert "X%" not in monitors[0].threshold


def test_calibrate_thresholds_replaces_word_placeholder():
    # #1244: the value-movement monitor ships "> configured per-tx and per-day
    # cap" (no literal "X"); it must still be calibrated to a concrete value.
    from audit_core.models import Monitor
    monitors = [Monitor(id="M1", type="value-movement",
                        threshold="> configured per-tx and per-day cap")]
    changed = calibrate_thresholds(monitors)
    assert changed == 1
    assert "configured" not in monitors[0].threshold
    assert any(c.isdigit() for c in monitors[0].threshold)


def test_calibrate_thresholds_leaves_concrete_value():
    # A concrete default (has numbers) is not re-flagged as a placeholder.
    from audit_core.models import Monitor
    monitors = [Monitor(id="M1", type="value-movement",
                        threshold="> 50000 USD per tx or > 250000 USD per day")]
    changed = calibrate_thresholds(monitors)
    assert changed == 0


def test_run_populates_manual_fields(tmp_path):
    monitoring = _plan(tmp_path)
    result = run_manual_monitoring(
        tmp_path, monitoring,
        report={"findings": []},
        owner="sre-team", war_room="#incident",
        pause_drill_date="2026-08-01",
    )
    assert isinstance(result, Monitoring)
    assert result.monitoringPlan.owner == "sre-team"
    assert result.incidentResponse.warRoomChannel == "#incident"
    assert result.incidentResponse.pauseDrillDate == "2026-08-01"
    assert result.incidentResponse.escalationTree
    # runbook links populated per monitor
    assert all(m.runbookLink for m in result.monitoringPlan.monitors)
    # bug-bounty payout tiers filled
    assert result.bugBounty.payoutTiers.critical
    assert result.bugBounty.triageSLA.acknowledge


def test_run_folds_scaffolds(tmp_path):
    monitoring = _plan(tmp_path)
    scaffolds = [{"id": "S1", "type": "forta-detector", "path": "scaffolds/x.js"}]
    result = run_manual_monitoring(
        tmp_path, monitoring, scaffolds=scaffolds,
        re_audit_workflow={"name": "re-audit", "action": "diff-aware-audit"},
    )
    assert len(result.scaffolds) == 1
    assert result.scaffolds[0].id == "S1"
    assert result.continuousAudit.reAuditWorkflow.name == "re-audit"


def test_bounty_scope_dedupes_report_files(tmp_path):
    monitoring = _plan(tmp_path)
    monitoring["bugBounty"]["scope"] = ["src/V.sol", "src/Safe.sol"]
    report = {"findings": [{"file": "src/V.sol"}]}
    result = run_manual_monitoring(tmp_path, monitoring, report=report)
    assert "src/V.sol" not in result.bugBounty.scope
    assert "src/Safe.sol" in result.bugBounty.scope


def test_schema_keys_include_scaffolds(tmp_path):
    result = run_manual_monitoring(tmp_path, _plan(tmp_path))
    assert "scaffolds" in result.to_dict()
