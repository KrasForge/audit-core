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


def test_bounty_scope_keeps_contracts_that_appear_in_findings(tmp_path):
    # #1742: an in-scope contract that appears in a finding's affectedCode is NOT
    # dropped from the bounty scope. The most-scrutinised code (contracts with
    # audit findings, where undiscovered variants are most likely) must stay in
    # the bounty; whole-contract exclusion undercut its purpose.
    monitoring = _plan(tmp_path)
    monitoring["bugBounty"]["scope"] = ["src/V.sol", "src/Safe.sol"]
    report = {"findings": [
        {"id": "H-01", "title": "reentrancy in withdraw",
         "affectedCode": "src/V.sol:42"},
    ]}
    result = run_manual_monitoring(tmp_path, monitoring, report=report)
    # core fix: BOTH contracts remain in scope, including the one with a finding.
    assert "src/V.sol" in result.bugBounty.scope
    assert "src/Safe.sol" in result.bugBounty.scope


def test_bounty_disclosed_finding_surfaced_as_out_of_scope(tmp_path):
    # #1742: instead of dropping the contract, the disclosed finding is surfaced
    # as a concrete out-of-scope item — a `known-reported` entry in the bounty
    # triage log (dedup baseline) — matching the markdown's "Findings already
    # disclosed" out-of-scope prose, but data-driven rather than prose-only.
    monitoring = _plan(tmp_path)
    monitoring["bugBounty"]["scope"] = ["src/V.sol"]
    report = {"findings": [
        {"id": "H-01", "title": "reentrancy in withdraw",
         "affectedCode": "src/V.sol:42"},
    ]}
    result = run_manual_monitoring(tmp_path, monitoring, report=report)
    triaged = result.bugBounty.submissionsTriaged
    assert any(e.startswith("H-01") and "known-reported" in e for e in triaged)
    # the contract itself stays in scope (the finding, not the file, is excluded).
    assert "src/V.sol" in result.bugBounty.scope


def test_submissions_triaged_seeded_from_report_findings(tmp_path):
    # #1252: the bounty triage log is pre-seeded with the known-issue dedup
    # baseline from report.json findings instead of staying silently empty.
    monitoring = _plan(tmp_path)
    report = {"findings": [
        {"id": "H-02", "title": "share-price inflation on first deposit"},
        {"id": "M-05", "title": "rounding in fee math"},
    ]}
    result = run_manual_monitoring(tmp_path, monitoring, report=report)
    log = result.bugBounty.submissionsTriaged
    assert len(log) == 2
    assert any(e.startswith("H-02") for e in log)
    assert all("known-reported" in e for e in log)


def test_submissions_triaged_empty_without_findings(tmp_path):
    # No findings → nothing to pre-seed; the log stays empty, not fabricated.
    result = run_manual_monitoring(
        tmp_path, _plan(tmp_path), report={"findings": []},
    )
    assert result.bugBounty.submissionsTriaged == []


def test_submissions_triaged_preserves_operator_log(tmp_path):
    # An already-populated log (operator-entered) is not overwritten by the seed.
    monitoring = _plan(tmp_path)
    monitoring["bugBounty"]["submissionsTriaged"] = ["SUB-1 — new (paid critical)"]
    result = run_manual_monitoring(
        tmp_path, monitoring, report={"findings": [{"id": "H-01"}]},
    )
    assert result.bugBounty.submissionsTriaged == ["SUB-1 — new (paid critical)"]


def test_schema_keys_include_scaffolds(tmp_path):
    result = run_manual_monitoring(tmp_path, _plan(tmp_path))
    assert "scaffolds" in result.to_dict()


def test_no_platform_fabrication_when_blank(tmp_path):
    # #1237: 10C no longer invents "Immunefi" when 10A found no active program.
    monitoring = _plan(tmp_path)  # _plan passes no recon → platform ""
    assert monitoring["bugBounty"]["platform"] == ""
    result = run_manual_monitoring(tmp_path, monitoring, report={"findings": []})
    assert result.bugBounty.platform == ""


def test_re_audit_scope_flips_status(tmp_path):
    # #1245: recording a re-audit scope stores the sign-off and flips the loop
    # into its terminal re-audit-triggered state.
    result = run_manual_monitoring(
        tmp_path, _plan(tmp_path),
        re_audit_scope="diff v1.2.0..v1.3.0",
        last_diff_reviewed="abc123",
    )
    assert result.continuousAudit.reAuditScope == "diff v1.2.0..v1.3.0"
    assert result.continuousAudit.lastDiffReviewed == "abc123"
    assert result.status == "re-audit-triggered"


def test_no_re_audit_scope_keeps_active_status(tmp_path):
    result = run_manual_monitoring(tmp_path, _plan(tmp_path))
    assert result.continuousAudit.reAuditScope == ""
    assert result.status == "monitoring-active"


def test_escalation_tree_hand_entry_overrides_default(tmp_path):
    # #1246: the operator's concrete escalation tree overrides the generic default.
    result = run_manual_monitoring(
        tmp_path, _plan(tmp_path),
        escalation_tree=["alice@oncall", "0xMultisig"],
    )
    assert result.incidentResponse.escalationTree == ["alice@oncall", "0xMultisig"]


def test_cli_monitor_finalize_threads_manual_levers(tmp_path):
    # #1246/#1245: the CLI entrypoint actually passes --escalation /
    # --re-audit-workflow / --re-audit-scope through (previously unwired).
    import argparse
    import json as _json

    from audit_core.cli import _cmd_monitor_finalize

    args = argparse.Namespace(
        repo=tmp_path, output_dir=tmp_path,
        monitoring=None, report=None,
        owner=None, on_call=None, war_room=None,
        pause_drill_date=None, runbook_base=None,
        escalation='["alice@oncall", "0xMultisig"]',
        re_audit_workflow='{"name": "re-audit", "action": "diff-aware-audit"}',
        re_audit_scope="diff v1..v2", last_diff_reviewed="abc123",
        markdown=False,
    )
    _cmd_monitor_finalize(args)

    out = _json.loads((tmp_path / "p10_monitoring" / "monitoring.json").read_text())
    assert out["incidentResponse"]["escalationTree"] == ["alice@oncall", "0xMultisig"]
    assert out["continuousAudit"]["reAuditScope"] == "diff v1..v2"
    assert out["continuousAudit"]["lastDiffReviewed"] == "abc123"
    assert out["continuousAudit"]["reAuditWorkflow"]["name"] == "re-audit"
    assert out["status"] == "re-audit-triggered"
