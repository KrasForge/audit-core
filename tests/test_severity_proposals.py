"""Tests for the Phase 7C severity-decision prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

import audit_core.phases.p7_severity_triage.severity_proposals as sp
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
    # `severity` rides along: leaving the pre-calibration value beside the
    # calibrated one is what made every direct reader wrong. (#3446)
    assert res["apply"]["applied"][0]["setKeys"] == ["finalSeverity", "severity"]
    assert f["severity"] == "critical"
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


class TestApplyLeavesNoContradiction:
    """#3446 — apply wrote only `finalSeverity`, so a record graded Critical
    still carried `severity: "undetermined"` and SARIF shipped it as `note`."""

    def _apply(self, prior_severity):
        tf = {"findings": [{"id": "F1", "severity": prior_severity}]}
        return apply_severity_decisions(
            tf, [{"findingId": "F1", "finalSeverity": "Critical"}],
        )["triagedFindings"]["findings"][0]

    def test_the_stale_severity_is_replaced(self):
        f = self._apply("undetermined")
        assert f["finalSeverity"] == "Critical"
        assert f["severity"] == "critical"

    def test_the_written_value_is_folded_to_the_ladder(self):
        tf = {"findings": [{"id": "F1", "severity": "medium"}]}
        f = apply_severity_decisions(
            tf, [{"findingId": "F1", "finalSeverity": "Info"}],
        )["triagedFindings"]["findings"][0]
        assert f["severity"] == "informational"

    def test_effective_severity_and_the_field_now_agree(self):
        from audit_core.models import effective_severity
        f = self._apply("undetermined")
        assert effective_severity(f).lower() == f["severity"]


class TestAnUnreadablePayloadIsAnError:
    """#3445 — an unrecognised wrapper key produced `applied: 0, skipped: 0`
    and exit 0, indistinguishable from a run with nothing to grade."""

    TF = {"findings": [{"id": "CAND-001", "severity": "medium"}]}
    ROW = {"findingId": "CAND-001", "finalSeverity": "High"}

    def test_the_other_plausible_wrappers_now_work(self):
        for key in ("decisions", "findings", "tasks", "items", "results"):
            res = apply_severity_decisions(
                {"findings": [{"id": "CAND-001", "severity": "medium"}]},
                {key: [self.ROW]})
            assert res["apply"]["appliedCount"] == 1, key

    def test_a_payload_nothing_can_read_raises(self):
        import pytest
        with pytest.raises(ValueError) as exc:
            apply_severity_decisions(self.TF, {"whatever": [self.ROW]})
        assert "whatever" in str(exc.value)
        assert "Accepted shapes" in str(exc.value)

    def test_a_genuinely_empty_input_is_still_a_clean_no_op(self):
        # "nothing to apply" must stay distinct from "could not read it".
        for empty in ({}, [], {"proposals": []}):
            res = apply_severity_decisions(self.TF, empty)
            assert res["apply"]["appliedCount"] == 0

    def test_both_documented_shapes_are_accepted(self):
        keyed = apply_severity_decisions(
            {"findings": [{"id": "CAND-001"}]},
            {"CAND-001": {"finalSeverity": "High"}})
        listed = apply_severity_decisions(
            {"findings": [{"id": "CAND-001"}]}, [self.ROW])
        assert keyed["apply"]["appliedCount"] == 1
        assert listed["apply"]["appliedCount"] == 1


class TestPrepareCoversWhatApplyCanAddress:
    """#3444 — prepare read severity-prep u severity-calibration while apply
    matched triaged-findings.json, so a real Critical was the 102nd record
    against 101 tasks and could never be graded through the handshake."""

    PREP = {"findings": [{"findingId": "CAND-001", "title": "a"}]}
    CAL = {"findings": [{"findingId": "CAND-001", "severitySuggestion": "High"}]}
    TRIAGED = {"findings": [
        {"id": "CAND-001"},
        {"id": "F-077", "severity": "critical",
         "title": "handleFees floors ibRatio to zero"},
    ]}

    def test_a_record_only_in_the_graded_ledger_gets_a_task(self):
        res = prepare_severity_decision_tasks(
            self.PREP, self.CAL, triaged_findings=self.TRIAGED)
        assert {t["findingId"] for t in res["tasks"]} == {"CAND-001", "F-077"}
        assert res["taskCount"] == 2

    def test_the_extra_record_carries_its_title(self):
        res = prepare_severity_decision_tasks(
            self.PREP, self.CAL, triaged_findings=self.TRIAGED)
        extra = next(t for t in res["tasks"] if t["findingId"] == "F-077")
        assert "handleFees" in extra["title"]

    def test_the_divergence_is_named_in_the_notes(self):
        res = prepare_severity_decision_tasks(
            self.PREP, self.CAL, triaged_findings=self.TRIAGED)
        assert "F-077" in res["notes"]
        assert "only in" in res["notes"]

    def test_no_triaged_input_is_the_previous_behaviour(self):
        res = prepare_severity_decision_tasks(self.PREP, self.CAL)
        assert {t["findingId"] for t in res["tasks"]} == {"CAND-001"}
        assert "only in" not in res["notes"]


class TestACorrectionCanBeRecorded:
    """#3491 — write-once justification, so a retraction could not be written.

    The pipeline is explicitly designed so later phases refute earlier
    conclusions — p4 has a refutation lane, p6 validates or retracts, p5
    disputes properties the fuzzers thought held. On the reported run p6
    corrected p7 in exactly the intended direction and the tool made recording
    it impossible, so retracted prose ("zero capital", and a hedge conceding a
    proven High might be QA) stayed on disk and flowed into the report.
    """

    @staticmethod
    def _applied():
        findings = {"findings": [{
            "id": "F-009", "finalSeverity": "high",
            "justification": "zero capital: the attacker only has to poll",
        }]}
        return findings

    def test_a_re_apply_without_a_reason_is_reported_as_refused_not_a_no_op(self):
        findings = self._applied()
        res = sp.apply_severity_decisions(findings, {"F-009": {
            "justification": "net theft of 10e18 against an honest baseline"}})
        assert res["apply"]["appliedCount"] == 0
        assert res["apply"]["refusedCount"] == 1
        assert res["apply"]["skipped"][0]["refused"] is True
        # `applied: 0, skipped: 1` used to read as "nothing needed changing".
        assert "REFUSED" in res["apply"]["notes"]
        assert "NOT written" in res["apply"]["skipped"][0]["reason"]
        # And the retracted text is still there, which is the harm.
        assert "zero capital" in findings["findings"][0]["justification"]

    def test_a_correction_with_a_reason_lands_and_keeps_the_prior_text(self):
        findings = self._applied()
        res = sp.apply_severity_decisions(findings, {"F-009": {
            "justification": "net theft of 10e18 against an honest baseline",
            "correctionReason": "p6 chain test retracted the zero-capital claim",
        }})
        assert res["apply"]["appliedCount"] == 1 and res["apply"]["refusedCount"] == 0
        record = findings["findings"][0]
        assert record["justification"].startswith("net theft of 10e18")
        # Provenance, not silent overwrite: the accountability the write-once
        # guard exists for survives.
        history = record["justificationHistory"]
        assert history[0]["supersededText"].startswith("zero capital")
        assert "p6 chain test" in history[0]["correctionReason"]

    def test_a_first_write_is_unaffected(self):
        findings = {"findings": [{"id": "F-001"}]}
        res = sp.apply_severity_decisions(findings, {"F-001": {
            "finalSeverity": "medium", "justification": "because"}})
        assert res["apply"]["appliedCount"] == 1 and res["apply"]["refusedCount"] == 0
        assert "justificationHistory" not in findings["findings"][0]

    # A correction may CLEAR a field, not only re-point it. The apply loop
    # skipped an empty proposal value unconditionally, so an auditor who
    # over-clustered could never un-mark a `duplicateOf`: the correction API was
    # one-directional. An explicit blank under `correctionReason` now clears.
    def test_a_correction_can_clear_duplicate_of(self):
        findings = {"findings": [{
            "id": "F-009", "finalSeverity": "high", "duplicateOf": "CAND-010",
        }]}
        res = sp.apply_severity_decisions(findings, {"F-009": {
            "finalSeverity": "high",
            "correctionReason": "revert family merge to strict same-defect",
            "duplicateOf": "",
        }})
        record = findings["findings"][0]
        assert record["duplicateOf"] == ""
        # The grade beside it is untouched, and the prior link is kept as
        # provenance rather than silently dropped.
        assert record["finalSeverity"] == "high"
        history = record["justificationHistory"]
        assert any(h["field"] == "duplicateOf"
                   and h["supersededText"] == "CAND-010" for h in history)
        assert res["apply"]["refusedCount"] == 0

    def test_clearing_duplicate_of_needs_a_correction_reason(self):
        # WITHOUT correctionReason the same blank is "nothing to say" and must
        # NOT erase a real link -- the guard the clear path is carved out of.
        findings = {"findings": [{"id": "F-009", "duplicateOf": "CAND-010"}]}
        sp.apply_severity_decisions(findings, {"F-009": {"duplicateOf": ""}})
        assert findings["findings"][0]["duplicateOf"] == "CAND-010"

    def test_an_empty_final_severity_can_never_blank_a_grade(self):
        # `finalSeverity` is excluded from the clearable set: an empty proposal
        # under a correction must not drop a record's grade.
        findings = {"findings": [{"id": "F-009", "finalSeverity": "high"}]}
        sp.apply_severity_decisions(findings, {"F-009": {
            "correctionReason": "typo", "finalSeverity": ""}})
        assert findings["findings"][0]["finalSeverity"] == "high"


# ── #3668: a task with no signals must refuse, not ask ──────────────────────


def test_a_task_with_no_prep_or_calibration_says_so():
    """`_INSTRUCTIONS` asks the agent to "weigh the 7A prep + 7B calibration
    signals", and for an orphan record every one of the thirteen context
    fields is null. #3534 put the condition in a summary note; the diagnostic
    has to travel with the record, because the note is not what the agent
    reading the task sees. (#3668)"""
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        prepare_severity_decision_tasks,
    )

    res = prepare_severity_decision_tasks(
        severity_prep={"findings": []},
        severity_calibration={"findings": []},
        triaged_findings={"findings": [{"id": "F-001", "title": "no gap reserve"}]},
    )
    task = next(t for t in res["tasks"] if t["findingId"] == "F-001")
    assert "No 7A prep or 7B calibration signals exist" in task["instructions"]
    assert "weighed" in task["instructions"]


def test_a_task_with_signals_keeps_the_normal_instructions():
    from audit_core.phases.p7_severity_triage.severity_proposals import (
        prepare_severity_decision_tasks,
    )

    res = prepare_severity_decision_tasks(
        severity_prep={"findings": [
            {"findingId": "F-002", "title": "t", "typicalSeverity": "High"}]},
        severity_calibration={"findings": []},
        triaged_findings={"findings": []},
    )
    task = next(t for t in res["tasks"] if t["findingId"] == "F-002")
    assert "No 7A prep" not in task["instructions"]


class TestRootCauseIsWritable:
    """`rootCause` reached the receipt but never the record. (#3745)

    The write loop iterated a hardcoded key tuple that omitted `rootCause`, so
    a proposal carrying one was accepted, echoed back verbatim in the receipt's
    `proposals` block, and discarded. A proposal carrying ONLY that key set no
    `setKeys`, so it landed in neither `applied` nor `skipped` and the receipt
    did not account for it at all -- 134 proposals in, 0 written, 0 reported.
    That made the phase's own closing contract ("fill `rootCause` on every
    calibrated record, normalise near-duplicate wording") unsatisfiable through
    the only auditor-facing write path the phase has.
    """

    def test_a_root_cause_is_persisted_onto_the_record(self):
        findings = {"findings": [{"id": "F-001", "rootCause": ""}]}
        res = sp.apply_severity_decisions(findings, {"F-001": {
            "rootCause": "Vault.sol:187 writes recipient with no zero check"}})
        assert findings["findings"][0]["rootCause"] == (
            "Vault.sol:187 writes recipient with no zero check")
        # And it is ACCOUNTED for: the silent third outcome is what hid this.
        assert res["apply"]["appliedCount"] == 1
        assert res["apply"]["applied"][0]["setKeys"] == ["rootCause"]

    def test_a_root_cause_only_proposal_is_never_silently_dropped(self):
        # Every proposal must resolve to an `applied` or a `skipped` row.
        findings = {"findings": [{"id": "F-001"}, {"id": "F-002"}]}
        res = sp.apply_severity_decisions(findings, {
            "F-001": {"rootCause": "A.sol:10 arms before validate"},
            "F-002": {"rootCause": "B.sol:20 unbounded loop"},
        })["apply"]
        accounted = ({r["findingId"] for r in res["applied"]}
                     | {r["findingId"] for r in res["skipped"]})
        assert accounted == {"F-001", "F-002"}

    def test_normalising_an_existing_root_cause_needs_a_correction_reason(self):
        # Same write-once guard as `justification`: normalising the wording of
        # an inherited `rootCause` is a correction and is recorded as one.
        findings = {"findings": [{"id": "F-003", "rootCause": "old wording"}]}
        sp.apply_severity_decisions(findings, {"F-003": {
            "rootCause": "canonical wording"}})
        assert findings["findings"][0]["rootCause"] == "old wording"

        res = sp.apply_severity_decisions(findings, {"F-003": {
            "correctionReason": "normalise to one text per mechanism",
            "rootCause": "canonical wording"}})
        record = findings["findings"][0]
        assert record["rootCause"] == "canonical wording"
        assert any(h["field"] == "rootCause"
                   and h["supersededText"] == "old wording"
                   for h in record["justificationHistory"])
        assert res["apply"]["refusedCount"] == 0

    def test_a_correction_can_clear_a_root_cause(self):
        # `rootCause` is free-form prose, so it is `_CLEARABLE` on the same
        # terms as `justification` / `duplicateOf`.
        findings = {"findings": [{"id": "F-004", "rootCause": "stale text"}]}
        sp.apply_severity_decisions(findings, {"F-004": {
            "correctionReason": "retracted, mechanism was misread",
            "rootCause": ""}})
        assert findings["findings"][0]["rootCause"] == ""

    def test_the_schema_hint_offers_the_field_it_can_write(self):
        # The hint and the write loop drifting apart IS the defect.
        assert "rootCause" in sp.schema_hint("code4rena")
