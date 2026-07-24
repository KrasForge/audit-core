"""Tests for the Phase 7C severity-decision prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p7_severity_triage.severity_proposals import (
    apply_severity_decisions,
    prepare_severity_decision_tasks,
)

_PREP = {"findings": [{"findingId": "F1", "title": "reentrancy",
                       "typicalSeverity": "high",
                       "platformRubric": {"suggestedSeverity": "high"}}]}
_CAL = {"findings": [{"findingId": "F1", "severitySuggestion": "high"}]}


def test_prepare_builds_one_task_per_finding_with_signals():
    res = prepare_severity_decision_tasks(_PREP, _CAL)
    assert res["taskCount"] == 1
    t = res["tasks"][0]
    assert t["findingId"] == "F1"
    assert t["targetFields"] == ["finalSeverity", "justification"]
    assert t["context"]["prep"]["typicalSeverity"] == "high"
    assert t["context"]["calibration"]["severitySuggestion"] == "high"
    # #2223: llmSeverity / severityReasoning are gone — no producer ever wrote
    # them, so the agent is no longer told to reconcile against a null.
    assert "llmSeverity" not in t["context"]["calibration"]
    assert "severityReasoning" not in t["context"]["calibration"]


def test_prepare_empty_without_inputs():
    res = prepare_severity_decision_tasks({}, {})
    assert res["taskCount"] == 0


def test_apply_sets_final_severity_and_justification():
    tf = {"findings": [{"id": "F1", "severity": "high"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1",
                                         "finalSeverity": "Critical",
                                         "justification": "drains all funds"}])
    f = res["triagedFindings"]["findings"][0]
    assert f["finalSeverity"] == "Critical"
    assert f["justification"] == "drains all funds"
    assert res["apply"]["appliedCount"] == 1


def test_apply_preserves_auditor_justification_but_fills_empty_final_severity():
    # Auditor hand-wrote a justification but left finalSeverity empty; a proposal
    # supplies a different justification and a finalSeverity.
    tf = {"findings": [{"id": "F1", "severity": "high",
                        "justification": "auditor's own reasoning"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1",
                                         "finalSeverity": "Critical",
                                         "justification": "agent reasoning"}])
    f = res["triagedFindings"]["findings"][0]
    # The auditor's justification is preserved (not overwritten)...
    assert f["justification"] == "auditor's own reasoning"
    # ...while the empty finalSeverity gets filled.
    assert f["finalSeverity"] == "Critical"
    assert res["apply"]["applied"][0]["setKeys"] == ["finalSeverity"]
    assert any(s.get("field") == "justification" and "already set" in s["reason"]
               for s in res["apply"]["skipped"])


def test_apply_fills_empty_justification():
    tf = {"findings": [{"id": "F1", "severity": "high"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1",
                                         "finalSeverity": "Critical",
                                         "justification": "drains all funds"}])
    f = res["triagedFindings"]["findings"][0]
    assert f["justification"] == "drains all funds"
    assert f["finalSeverity"] == "Critical"


def test_apply_never_clobbers_auditor_grade():
    tf = {"findings": [{"id": "F1", "severity": "high", "finalSeverity": "Medium"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1", "finalSeverity": "Critical"}])
    assert res["triagedFindings"]["findings"][0]["finalSeverity"] == "Medium"
    assert "already set" in res["apply"]["skipped"][0]["reason"]


def test_apply_skips_unknown_finding():
    # A populated triaged set with a genuinely unmatched id → "unknown finding id".
    tf = {"findings": [{"id": "F1", "severity": "high"}]}
    res = apply_severity_decisions(tf, [{"findingId": "X", "finalSeverity": "Low"}])
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0]["reason"] == "unknown finding id"


def test_apply_empty_triaged_findings_gives_actionable_reason():
    # #1959: an EMPTY triaged-findings.json (severity_triage not run yet) must NOT
    # masquerade as "unknown finding id" — the skip reason must point at the real
    # cause so the fix ("run severity_triage first") is obvious.
    res = apply_severity_decisions({"findings": []},
                                   [{"findingId": "X", "finalSeverity": "Low"}])
    assert res["apply"]["appliedCount"] == 0
    reason = res["apply"]["skipped"][0]["reason"]
    assert "severity_triage" in reason
    assert "unknown finding id" != reason


def test_apply_matches_finding_by_findingid_key_precedence():
    # Regression for #1758: prepare keys tasks by ``findingId or id`` (and emits
    # them under ``findingId``), so a triaged record whose ``findingId`` differs
    # from its ``id`` must still resolve on apply — not drop into
    # ``skipped: unknown finding id``.
    tf = {"findings": [{"id": "internal-7", "findingId": "F1", "severity": "high"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1",
                                         "finalSeverity": "Critical",
                                         "justification": "drains all funds"}])
    f = res["triagedFindings"]["findings"][0]
    assert f["finalSeverity"] == "Critical"
    assert f["justification"] == "drains all funds"
    assert res["apply"]["appliedCount"] == 1
    assert res["apply"]["skipped"] == []


def test_apply_falls_back_to_id_when_no_findingid():
    # The common flow (record keyed by ``id`` only, proposal keyed by the same
    # value) keeps working — ``findingId`` precedence falls back to ``id``.
    tf = {"findings": [{"id": "F1", "severity": "high"}]}
    res = apply_severity_decisions(tf, [{"findingId": "F1",
                                         "finalSeverity": "High"}])
    assert res["apply"]["appliedCount"] == 1
    assert res["triagedFindings"]["findings"][0]["finalSeverity"] == "High"


def test_apply_writes_artifacts(tmp_path):
    tf = {"findings": [{"id": "F1"}]}
    apply_severity_decisions(tf, [{"findingId": "F1", "finalSeverity": "High"}],
                             output_dir=tmp_path)
    assert (tmp_path / "triaged-findings.json").is_file()
    applied = json.loads((tmp_path / "severity-decisions-applied.json").read_text())
    assert applied["appliedCount"] == 1
    assert "proposals" in applied
