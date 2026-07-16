"""Tests for the Phase 6C author-field prepare/apply MCP handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p6_exploit_development.author_proposals import (
    _normalise_proposals,
    apply_author_field_proposals,
    prepare_author_field_tasks,
)

_EMPTY_FINDING = {
    "id": "F1", "title": "reentrancy drain", "classification": "theft",
    "status": "proven", "sourceId": "S1", "poc": {"file": "test/E.t.sol"},
    "rootCause": "", "impact": "", "preconditions": [], "callSequence": [],
    "invariantViolated": "", "redTeamReason": "",
}
_AUTHORED_FINDING = {
    "id": "F2", "title": "authored", "rootCause": "human", "impact": "set",
    "preconditions": ["x"], "callSequence": ["a"], "invariantViolated": "inv",
    "redTeamReason": "real",
}


# ── prepare ──────────────────────────────────────────────────────────────

def test_prepare_emits_task_only_for_empty_fields():
    vf = {"findings": [_EMPTY_FINDING, _AUTHORED_FINDING]}
    res = prepare_author_field_tasks(vf)
    assert res["taskCount"] == 1
    task = res["tasks"][0]
    assert task["findingId"] == "F1"
    assert set(task["targetFields"]) == {
        "rootCause", "impact", "preconditions", "callSequence",
        "invariantViolated", "redTeamReason",
    }
    # schema hint documents every author field
    assert set(res["schemaHint"]) == set(task["targetFields"])


def test_prepare_carries_matched_violation():
    vf = {"findings": [_EMPTY_FINDING]}
    tr = {"violations": [{"sourceId": "S1", "invariant": "no-neg-balance"}]}
    res = prepare_author_field_tasks(vf, tr)
    assert res["tasks"][0]["context"]["violation"]["invariant"] == "no-neg-balance"


def test_prepare_no_tasks_when_all_authored():
    res = prepare_author_field_tasks({"findings": [_AUTHORED_FINDING]})
    assert res["taskCount"] == 0
    assert "nothing to propose" in res["notes"]


def test_prepare_writes_artifact(tmp_path):
    prepare_author_field_tasks({"findings": [_EMPTY_FINDING]}, output_dir=tmp_path)
    assert (tmp_path / "author-field-tasks.json").is_file()


# ── apply ────────────────────────────────────────────────────────────────

def _fresh_vf():
    return {"findings": [dict(_EMPTY_FINDING), dict(_AUTHORED_FINDING)]}


def test_apply_fills_empty_fields():
    vf = _fresh_vf()
    proposals = [{"findingId": "F1", "rootCause": "missing CEI",
                  "impact": "full drain", "preconditions": ["1 wei"],
                  "callSequence": ["deposit", "withdraw"],
                  "invariantViolated": "sum==bal", "redTeamReason": "one-tx"}]
    res = apply_author_field_proposals(vf, proposals)
    f1 = next(f for f in res["validatedFindings"]["findings"] if f["id"] == "F1")
    assert f1["rootCause"] == "missing CEI"
    assert f1["callSequence"] == ["deposit", "withdraw"]
    assert res["apply"]["appliedCount"] == 1
    assert res["apply"]["applied"][0]["filledFields"] == [
        "rootCause", "impact", "preconditions", "callSequence",
        "invariantViolated", "redTeamReason",
    ]


def test_apply_never_clobbers_authored_value():
    vf = _fresh_vf()
    proposals = [{"findingId": "F2", "rootCause": "AGENT SHOULD NOT CLOBBER"}]
    res = apply_author_field_proposals(vf, proposals)
    f2 = next(f for f in res["validatedFindings"]["findings"] if f["id"] == "F2")
    assert f2["rootCause"] == "human"  # preserved
    assert any(s.get("reason") == "already authored" for s in res["apply"]["skipped"])


def test_apply_skips_unknown_finding():
    res = apply_author_field_proposals(_fresh_vf(), [{"findingId": "NOPE",
                                                      "rootCause": "x"}])
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0]["reason"] == "unknown finding id"


def test_apply_ignores_empty_proposed_values():
    vf = _fresh_vf()
    res = apply_author_field_proposals(vf, [{"findingId": "F1", "rootCause": ""}])
    f1 = next(f for f in res["validatedFindings"]["findings"] if f["id"] == "F1")
    assert f1["rootCause"] == ""  # empty proposal is not applied
    assert res["apply"]["appliedCount"] == 0


def test_apply_skips_finding_with_empty_id():
    # A finding with no id must not become a write target. Previously it
    # collapsed onto the shared key "" (last-wins); now it is dropped from the
    # lookup and recorded so the collapse is no longer silent.
    orphan = {"id": "", "rootCause": "", "impact": ""}
    vf = {"findings": [orphan]}
    # A mapping-form proposal keyed by "" reaches apply (the list form drops an
    # empty findingId in _normalise_proposals).
    res = apply_author_field_proposals(vf, {"": {"rootCause": "WRONG"}})
    assert res["validatedFindings"]["findings"][0]["rootCause"] == ""  # untouched
    assert res["apply"]["appliedCount"] == 0
    reasons = [s["reason"] for s in res["apply"]["skipped"]]
    assert "finding has no id" in reasons
    assert "unknown finding id" in reasons


def test_apply_skips_finding_with_null_id():
    # An explicit JSON `null` id must be treated as no-id, NOT keyed as the
    # string "None". `str(f.get("id", ""))` only defaults on an absent key, so a
    # {"id": null} finding was keyed "None" and a proposal for "None" landed on
    # it. Now it is dropped from the lookup and recorded "finding has no id".
    orphan = {"id": None, "rootCause": "", "impact": ""}
    vf = {"findings": [orphan]}
    res = apply_author_field_proposals(vf, {"None": {"rootCause": "WRONG"}})
    assert res["validatedFindings"]["findings"][0]["rootCause"] == ""  # untouched
    assert res["apply"]["appliedCount"] == 0
    reasons = [s["reason"] for s in res["apply"]["skipped"]]
    assert "finding has no id" in reasons          # null id flagged as no-id
    assert "unknown finding id" in reasons          # "None" matched nothing


def test_apply_detects_duplicate_finding_ids():
    # Two findings share id "DUP"; a proposal for "DUP" must not silently land
    # on one of them (previously last-wins onto the wrong finding).
    a = {"id": "DUP", "rootCause": "", "impact": ""}
    b = {"id": "DUP", "rootCause": "", "impact": ""}
    vf = {"findings": [a, b]}
    res = apply_author_field_proposals(
        vf, [{"findingId": "DUP", "rootCause": "WRONG"}])
    findings = res["validatedFindings"]["findings"]
    assert all(f["rootCause"] == "" for f in findings)  # neither written
    assert res["apply"]["appliedCount"] == 0
    assert any(s["reason"] == "duplicate finding id"
               for s in res["apply"]["skipped"])


def test_normalise_mapping_strips_id_aliases():
    # Mapping-form fields carrying id/findingId are stripped, matching the list
    # form and keeping the recorded provenance clean.
    got = _normalise_proposals(
        {"F1": {"findingId": "F1", "id": "F1", "rootCause": "x"}})
    assert got == {"F1": {"rootCause": "x"}}


def test_apply_writes_both_artifacts(tmp_path):
    vf = _fresh_vf()
    apply_author_field_proposals(
        vf, [{"findingId": "F1", "rootCause": "x"}], output_dir=tmp_path)
    assert (tmp_path / "validated-findings.json").is_file()
    proposals_art = json.loads((tmp_path / "author-field-proposals.json").read_text())
    assert proposals_art["appliedCount"] == 1
    assert "proposals" in proposals_art  # provenance retained


# ── proposal-shape normalisation ─────────────────────────────────────────

def test_normalise_accepts_wrapped_list():
    got = _normalise_proposals({"proposals": [{"findingId": "F1", "rootCause": "x"}]})
    assert got == {"F1": {"rootCause": "x"}}


def test_normalise_accepts_bare_list_and_id_alias():
    got = _normalise_proposals([{"id": "F1", "impact": "y"}])
    assert got == {"F1": {"impact": "y"}}


def test_normalise_accepts_mapping():
    got = _normalise_proposals({"F1": {"rootCause": "x"}})
    assert got == {"F1": {"rootCause": "x"}}
