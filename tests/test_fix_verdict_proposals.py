"""Tests for the Phase 9 fix-verdict prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p9_remediation.fix_verdict_proposals import (
    apply_rootcause_verdicts,
    prepare_rootcause_verdict_tasks,
)

_REM = {"fixes": [
    {"findingId": "F1", "commitHash": "abc", "status": "fix-identified",
     "pocResult": "exploit-neutralised", "rootCauseAddressed": True},
    {"findingId": "F2", "commitHash": "", "status": "not-fixed"},
]}
_TRIAGED = {"findings": [{"id": "F1", "rootCause": "no reentrancy guard"}]}


def test_prepare_builds_task_only_for_reviewable_fixes(tmp_path):
    res = prepare_rootcause_verdict_tasks(_REM, _TRIAGED, repo=tmp_path,
                                          skip_tools=True)
    assert res["taskCount"] == 1  # only the fix-identified one
    t = res["tasks"][0]
    assert t["findingId"] == "F1"
    assert t["context"]["rootCause"] == "no reentrancy guard"
    assert t["context"]["pocResult"] == "exploit-neutralised"


def test_prepare_empty_without_reviewable_fixes(tmp_path):
    res = prepare_rootcause_verdict_tasks({"fixes": []}, {}, repo=tmp_path,
                                          skip_tools=True)
    assert res["taskCount"] == 0


def test_apply_records_valid_verdicts_only(tmp_path):
    res = apply_rootcause_verdicts([
        {"findingId": "F1", "rootCauseVerdict": "fixed-root-cause",
         "rootCauseRationale": "adds nonReentrant"},
        {"findingId": "F2", "rootCauseVerdict": "bogus"},
    ], output_dir=tmp_path)
    assert res["appliedCount"] == 1
    assert res["verdicts"][0]["rootCauseVerdict"] == "fixed-root-cause"
    assert any("invalid verdict" in s["reason"] for s in res["skipped"])


def test_apply_never_clobbers_existing_verdict(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "fixed-root-cause"}],
                             output_dir=tmp_path)
    res = apply_rootcause_verdicts([{"findingId": "F1",
                                     "rootCauseVerdict": "symptom-only"}],
                                   output_dir=tmp_path)
    # existing verdict preserved; the second is skipped
    assert res["appliedCount"] == 0
    assert any("already recorded" in s["reason"] for s in res["skipped"])
    overlay = json.loads((tmp_path / "rootcause-verdicts.json").read_text())
    v = next(v for v in overlay["verdicts"] if v["findingId"] == "F1")
    assert v["rootCauseVerdict"] == "fixed-root-cause"


def test_apply_writes_durable_overlay(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "symptom-only"}],
                             output_dir=tmp_path)
    overlay = json.loads((tmp_path / "rootcause-verdicts.json").read_text())
    assert overlay["verdicts"][0]["findingId"] == "F1"
