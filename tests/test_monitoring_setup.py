"""Tests for Phase 10 — monitoring setup (#531)."""

from __future__ import annotations

from audit_core.models import (
    FindingIdentity,
    Monitoring,
    TriagedFinding,
    canonical_finding_id,
)
from audit_core.phases.p10_monitoring.monitoring_setup import (
    run_monitoring_setup,
)


def test_empty_inputs(tmp_path):
    mon = run_monitoring_setup(tmp_path)
    assert isinstance(mon, Monitoring)
    assert mon.status == "monitoring-active"
    # Default diff triggers always present.
    # The four on-chain classes plus `code-change` (#3909).
    assert len(mon.continuousAudit.diffTriggers) == 5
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
        "bugBounty", "invariantCoverage", "scaffolds", "findingTraceability",
        "status",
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


def test_finding_traceability_loop_closes_to_real_monitor(tmp_path):
    # #1286: p10 reads each report TraceLink.monitorRef (the invariant-description
    # join key p8 emits) and resolves it through invariantCoverage to the live
    # monitor id — closing the finding→PoC→invariant→monitor loop that was
    # write-only (p8 wrote monitorRef; no p9/p10 code ever read it).
    invariants = {"accounting": [{"description": "totalAssets == sum(balances)"}]}
    report = {
        "findings": [{"id": "H-01", "title": "drain", "severity": "high"}],
        "traceability": [{
            "findingId": "H-01",
            "title": "drain",
            "sourcePhase": "p4_manual_review",
            "sourceId": "F-3",
            "pocFile": "test/Exploit.t.sol",
            "invariantViolated": "totalAssets == sum(balances)",
            # p8's join key is the invariant description, not a monitor id.
            "monitorRef": "totalAssets == sum(balances)",
        }],
    }
    mon = run_monitoring_setup(tmp_path, invariants=invariants, report=report)

    # The invariant is monitored, so coverage carries a real live monitor id.
    cov = mon.invariantCoverage.entries[0]
    assert cov.status == "monitored"
    real_id = cov.monitorId
    assert real_id and any(m.id == real_id for m in mon.monitoringPlan.monitors)

    # Loop closed: the finding's link now points at the real monitor id (not the
    # invariant description), and it survives serialisation for downstream readers.
    assert len(mon.findingTraceability) == 1
    link = mon.findingTraceability[0]
    assert link.findingId == "H-01"
    assert link.monitorRef == real_id
    assert link.monitorRef != "totalAssets == sum(balances)"
    assert link.pocFile == "test/Exploit.t.sol"  # rest of the lineage preserved
    assert mon.to_dict()["findingTraceability"][0]["monitorRef"] == real_id


def test_finding_traceability_degrades_without_live_monitor(tmp_path):
    # #1286: a traced finding whose invariant has no live monitor (or no report at
    # all) yields no closed link — no monitor id is fabricated for an unwatched
    # finding. Here there are no invariants, so nothing can resolve.
    report = {"traceability": [{
        "findingId": "H-01", "invariantViolated": "x == y", "monitorRef": "x == y",
    }]}
    assert run_monitoring_setup(tmp_path, report=report).findingTraceability == []
    assert run_monitoring_setup(tmp_path).findingTraceability == []


def test_monitor_carries_canonical_finding_id(tmp_path):
    # #1284: the monitor that guards a traced finding carries the canonical
    # finding identity (report id + source id) on Monitor.findingId/sourceId, so
    # a monitor→finding join keys on the carried field with NO reverse scan of
    # findingTraceability and NO hand-rebuilt CAND→H map.
    invariants = {"accounting": [{"description": "totalAssets == sum(balances)"}]}
    report = {
        "findings": [{"id": "H-01", "title": "drain", "severity": "high"}],
        "traceability": [{
            "findingId": "H-01",
            "title": "drain",
            "sourcePhase": "p4_manual_review",
            "sourceId": "F-3",
            "invariantViolated": "totalAssets == sum(balances)",
            "monitorRef": "totalAssets == sum(balances)",
        }],
    }
    mon = run_monitoring_setup(tmp_path, invariants=invariants, report=report)

    # The guarding monitor is the one the closed link resolved monitorRef to.
    link = mon.findingTraceability[0]
    guarding = [m for m in mon.monitoringPlan.monitors if m.id == link.monitorRef]
    assert len(guarding) == 1
    m = guarding[0]

    # Join keys on the carried canonical id directly — no reverse scan needed.
    assert m.findingId == "H-01"
    assert m.sourceId == "F-3"
    # Survives serialisation for downstream (p-after) readers.
    md = next(
        x for x in mon.to_dict()["monitoringPlan"]["monitors"] if x["id"] == m.id
    )
    assert md["findingId"] == "H-01" and md["sourceId"] == "F-3"

    # Monitors that guard no traced finding stay blank (no fabricated id).
    others = [x for x in mon.monitoringPlan.monitors if x.id != link.monitorRef]
    assert all(x.findingId == "" for x in others)


def test_canonical_finding_id_precedence_and_legacy_fallback():
    # #1284: one shared derivation replaces the scattered
    # `findingId or id or candidateId` copies. Explicit upstream findingId wins.
    assert canonical_finding_id(
        {"findingId": "CAND-1", "id": "H-01", "candidateId": "X"},
    ) == "CAND-1"
    # A legacy record carrying only `id` (a p7 TriagedFinding: id == CAND) still
    # resolves via fallback — no findingId needed.
    assert canonical_finding_id(TriagedFinding(id="CAND-9", sourceId="F-2")) == "CAND-9"
    # Bare source-only record falls back to the F- id.
    assert canonical_finding_id({"sourceId": "F-7"}) == "F-7"
    # Works on dataclass instances as well as dicts, and empty → "".
    assert canonical_finding_id({}) == ""


def test_finding_identity_canonical_id():
    # #1284: the structured carrier picks the most-specific id-space present.
    assert FindingIdentity(assignedId="H-01", candidateId="CAND-1", p4Id="F-1").canonicalId == "H-01"
    assert FindingIdentity(candidateId="CAND-1", p4Id="F-1").canonicalId == "CAND-1"
    assert FindingIdentity(p4Id="F-1").canonicalId == "F-1"
