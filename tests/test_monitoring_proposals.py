"""Tests for the Phase 10C monitoring-finalisation prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p10_monitoring.monitoring_proposals import (
    apply_monitoring_finalization,
    prepare_monitoring_finalization_tasks,
)

# A monitoring.json straight out of 10A/10B: empty human-owned fields and a
# monitor still on a placeholder threshold.
_MONITORING = {
    "monitoringPlan": {
        "owner": "", "onCallRotation": "", "coverageSource": "invariants",
        "monitors": [
            {"id": "m1", "type": "value-movement", "tool": "forta",
             "threshold": "> configured per-tx and per-day cap", "severity": "high"},
            {"id": "m2", "type": "oracle-deviation", "tool": "forta",
             "threshold": "deviation > 2% or staleness > heartbeat"},
        ],
    },
    "incidentResponse": {
        "pauseDrillDate": "", "escalationTree": [], "warRoomChannel": "",
    },
    "bugBounty": {
        "platform": "", "scope": ["src/Vault.sol", "src/Oracle.sol"],
        "payoutTiers": {"critical": "", "high": "", "medium": "", "low": ""},
        "triageSLA": {"acknowledge": "", "validate": "", "payout": ""},
    },
    "scaffolds": [
        {"type": "incident-runbook", "path": "runbooks/pause.md"},
    ],
}

_REPORT = {"findings": [{"id": "F1", "title": "reentrancy",
                        "affectedCode": "src/Vault.sol:42"}]}


def test_prepare_builds_a_task_per_empty_section():
    res = prepare_monitoring_finalization_tasks(_MONITORING, report=_REPORT)
    ids = {t["id"] for t in res["tasks"]}
    # ownership, incident-response, bug-bounty, and only the placeholder monitor.
    assert ids == {"ownership", "incident-response", "bug-bounty", "threshold:m1"}
    assert res["taskCount"] == 4


def test_prepare_ownership_targets_only_empty_fields():
    res = prepare_monitoring_finalization_tasks(_MONITORING)
    own = next(t for t in res["tasks"] if t["id"] == "ownership")
    assert own["targetFields"] == ["owner", "onCallRotation"]


def test_prepare_bounty_context_excludes_report_files():
    res = prepare_monitoring_finalization_tasks(_MONITORING, report=_REPORT)
    bounty = next(t for t in res["tasks"] if t["id"] == "bug-bounty")
    assert bounty["context"]["reportFindingFiles"] == ["src/Vault.sol"]
    # scope is already set, so it isn't a target field; platform/tiers/SLA are.
    assert "scope" not in bounty["targetFields"]
    assert "platform" in bounty["targetFields"]


def test_prepare_threshold_task_carries_calibrated_default():
    res = prepare_monitoring_finalization_tasks(_MONITORING)
    th = next(t for t in res["tasks"] if t["id"] == "threshold:m1")
    assert th["section"] == "threshold"
    assert th["context"]["calibratedDefault"]  # a concrete default exists


def test_prepare_empty_when_nothing_to_fill():
    finalised = {
        "monitoringPlan": {"owner": "sec-team", "onCallRotation": "pagerduty",
                           "monitors": []},
        "incidentResponse": {"pauseDrillDate": "2026-01-01",
                             "escalationTree": ["a"], "warRoomChannel": "#w"},
        "bugBounty": {"platform": "Immunefi", "scope": ["x"],
                      "payoutTiers": {"critical": "$1", "high": "", "medium": "",
                                      "low": ""},
                      "triageSLA": {"acknowledge": "24h", "validate": "",
                                    "payout": ""}},
    }
    res = prepare_monitoring_finalization_tasks(finalised)
    assert res["taskCount"] == 0


def test_apply_sets_ownership_and_threshold():
    mon = json.loads(json.dumps(_MONITORING))
    res = apply_monitoring_finalization(mon, [
        {"id": "ownership", "owner": "sec-team", "onCallRotation": "pagerduty"},
        {"id": "threshold:m1", "threshold": "> 100000 USD per tx"},
    ])
    plan = res["monitoring"]["monitoringPlan"]
    assert plan["owner"] == "sec-team"
    assert plan["onCallRotation"] == "pagerduty"
    assert plan["monitors"][0]["threshold"] == "> 100000 USD per tx"
    assert res["apply"]["appliedCount"] == 2


def test_apply_sets_nested_bounty_tiers():
    mon = json.loads(json.dumps(_MONITORING))
    res = apply_monitoring_finalization(mon, [
        {"id": "bug-bounty", "platform": "Immunefi",
         "payoutTiers": {"critical": "$100k", "high": "$25k",
                         "medium": "$5k", "low": "$1k"}},
    ])
    bb = res["monitoring"]["bugBounty"]
    assert bb["platform"] == "Immunefi"
    assert bb["payoutTiers"]["critical"] == "$100k"


def test_apply_never_clobbers_operator_value():
    mon = json.loads(json.dumps(_MONITORING))
    mon["monitoringPlan"]["owner"] = "already-set"
    res = apply_monitoring_finalization(mon, [
        {"id": "ownership", "owner": "sec-team", "onCallRotation": "pagerduty"},
    ])
    plan = res["monitoring"]["monitoringPlan"]
    assert plan["owner"] == "already-set"       # preserved
    assert plan["onCallRotation"] == "pagerduty"  # empty one still filled
    assert res["apply"]["applied"][0]["setKeys"] == ["onCallRotation"]


def test_apply_skips_non_placeholder_threshold():
    mon = json.loads(json.dumps(_MONITORING))
    res = apply_monitoring_finalization(mon, [
        {"id": "threshold:m2", "threshold": "> 5%"},  # m2 already concrete
    ])
    assert res["apply"]["appliedCount"] == 0
    assert "already set" in res["apply"]["skipped"][0]["reason"]


def test_apply_skips_unknown_task_and_monitor():
    mon = json.loads(json.dumps(_MONITORING))
    res = apply_monitoring_finalization(mon, [
        {"id": "nonsense", "foo": "bar"},
        {"id": "threshold:ghost", "threshold": "> 1"},
    ])
    reasons = {s["reason"] for s in res["apply"]["skipped"]}
    assert "unknown task id" in reasons
    assert "unknown monitor id" in reasons


def test_apply_writes_artifacts(tmp_path):
    mon = json.loads(json.dumps(_MONITORING))
    apply_monitoring_finalization(
        mon, [{"id": "ownership", "owner": "sec-team"}], output_dir=tmp_path,
    )
    assert (tmp_path / "monitoring.json").is_file()
    applied = json.loads(
        (tmp_path / "monitoring-finalization-applied.json").read_text()
    )
    assert applied["appliedCount"] == 1
    assert "proposals" in applied


def test_prepare_writes_tasks_artifact(tmp_path):
    prepare_monitoring_finalization_tasks(
        _MONITORING, report=_REPORT, output_dir=tmp_path,
    )
    tasks = json.loads(
        (tmp_path / "monitoring-finalization-tasks.json").read_text()
    )
    assert tasks["taskCount"] == 4
