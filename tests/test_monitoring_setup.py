"""Tests for Phase 10 — monitoring setup (#531)."""

from __future__ import annotations

from audit_core.models import Monitoring
from audit_core.phases.p10_monitoring.monitoring_setup import (
    run_monitoring_setup,
)


def test_empty_inputs(tmp_path):
    mon = run_monitoring_setup(tmp_path)
    assert isinstance(mon, Monitoring)
    assert mon.status == "monitoring-active"
    # Default diff triggers always present.
    assert len(mon.continuousAudit.diffTriggers) == 4
    assert mon.monitoringPlan.monitors == []


def test_derives_monitors_from_artifacts(tmp_path):
    actors = {"actors": [
        {"name": "Owner", "trustLevel": "privileged", "powers": ["setFee", "pause"]},
        {"name": "User", "trustLevel": "untrusted", "powers": []},
    ]}
    value_flow = {
        "valueCustody": {"direct": ["Vault.sol"]},
        "feeExtractionPoints": ["Vault.withdraw"],
        "oracleRisks": {"twapShortWindows": ["Pool.sol"]},
    }
    invariants = {"accounting": [{"description": "totalAssets == sum(balances)"}]}
    remediation = {"operationalReadiness": {
        "emergencyProcedures": "pause() guarded by 2/3 multisig",
        "monitoring": ["watch for large withdrawals"],
    }}
    recon = {"activeBountyProgram": True}
    scope = {"scope": {"inScope": ["src/Vault.sol", "src/Pool.sol"]}}

    mon = run_monitoring_setup(
        tmp_path,
        actors=actors,
        value_flow=value_flow,
        invariants=invariants,
        remediation=remediation,
        recon=recon,
        scope=scope,
    )
    types = {m.type for m in mon.monitoringPlan.monitors}
    assert "privileged-action" in types      # from Owner
    assert "value-movement" in types         # from custody + fees
    assert "oracle-deviation" in types       # from oracle risks
    assert "invariant" in types              # from invariants + remediation rec

    # Only the privileged actor produced a privileged-action monitor.
    priv = [m for m in mon.monitoringPlan.monitors if m.type == "privileged-action"]
    assert len(priv) == 1
    assert priv[0].owner == "Owner"

    # IR playbook + watched contracts + bounty derived.
    assert "multisig" in mon.incidentResponse.onChainResponsePlaybook
    assert "src/Vault.sol" in mon.continuousAudit.watchedContracts
    assert mon.bugBounty.platform == "Immunefi"
    assert "src/Pool.sol" in mon.bugBounty.scope


def test_to_dict_matches_schema_keys(tmp_path):
    d = run_monitoring_setup(tmp_path).to_dict()
    assert set(d.keys()) == {
        "monitoringPlan", "incidentResponse", "continuousAudit",
        "bugBounty", "invariantCoverage", "scaffolds", "status",
    }
    assert set(d["bugBounty"].keys()) >= {
        "platform", "scope", "payoutTiers", "triageSLA", "dedupSource",
        "submissionsTriaged",
    }


def test_no_active_bounty_program_leaves_platform_blank(tmp_path):
    # #1237: without an active bounty program no platform is fabricated.
    mon = run_monitoring_setup(tmp_path, recon={})
    assert mon.bugBounty.platform == ""


def test_triage_sla_populated_by_10a(tmp_path):
    # #1250: 10A emits the documented triage windows, not a blank shell.
    mon = run_monitoring_setup(tmp_path, recon={"activeBountyProgram": True})
    assert mon.bugBounty.triageSLA.acknowledge == "24h"
    assert mon.bugBounty.triageSLA.validate == "72h"


def test_report_findings_seed_known_finding_monitors(tmp_path):
    # #1241: the threaded report.json is the documented 10.1 incident-response
    # input ("known attack vectors to expect a live variant of"). 10A now reads
    # it: each material finding becomes a known-finding monitor in the live plan.
    report = {"findings": [
        {"id": "C-01", "title": "price manipulation", "severity": "critical"},
        {"id": "H-02", "title": "reentrancy on withdraw", "severity": "high"},
        {"id": "L-09", "title": "missing event", "severity": "low"},  # skipped
    ]}
    mon = run_monitoring_setup(tmp_path, report=report)
    kf = [m for m in mon.monitoringPlan.monitors if m.type == "known-finding"]
    # Only the material (critical/high) findings seed monitors; low is skipped.
    assert len(kf) == 2
    triggers = " ".join(m.trigger for m in kf)
    assert "C-01" in triggers and "H-02" in triggers
    assert "L-09" not in triggers
    # severity is carried through from the finding.
    assert {m.severity for m in kf} == {"critical", "high"}


def test_absent_report_findings_is_clean_noop(tmp_path):
    # #1241: no report / empty findings → no known-finding monitors (no-op),
    # so an absent report never fabricates a live-variant watcher.
    for report in (None, {}, {"findings": []}):
        kwargs = {} if report is None else {"report": report}
        mon = run_monitoring_setup(tmp_path, **kwargs)
        assert [m for m in mon.monitoringPlan.monitors
                if m.type == "known-finding"] == []
