"""Tests for the Phase 9 fix-verdict prepare/apply handshake (posture B).

Each test exercises exactly one behaviour (#1774): the prepare filter is separated
from the task payload, and the apply valid/invalid/re-apply/corrupt/coercion paths
each get their own assertion so a failure names the broken behaviour.
"""

from __future__ import annotations

import json

import pytest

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


# ── prepare ──────────────────────────────────────────────────────────────


def test_prepare_builds_task_only_for_reviewable_fixes(tmp_path):
    res = prepare_rootcause_verdict_tasks(_REM, _TRIAGED, repo=tmp_path,
                                          skip_tools=True)
    assert res["taskCount"] == 1  # only the fix-identified one


def test_prepare_task_carries_finding_id(tmp_path):
    res = prepare_rootcause_verdict_tasks(_REM, _TRIAGED, repo=tmp_path,
                                          skip_tools=True)
    assert res["tasks"][0]["findingId"] == "F1"


def test_prepare_task_carries_root_cause_from_triage(tmp_path):
    res = prepare_rootcause_verdict_tasks(_REM, _TRIAGED, repo=tmp_path,
                                          skip_tools=True)
    assert res["tasks"][0]["context"]["rootCause"] == "no reentrancy guard"


def test_prepare_task_carries_poc_result(tmp_path):
    res = prepare_rootcause_verdict_tasks(_REM, _TRIAGED, repo=tmp_path,
                                          skip_tools=True)
    assert res["tasks"][0]["context"]["pocResult"] == "exploit-neutralised"


def test_prepare_empty_without_reviewable_fixes(tmp_path):
    res = prepare_rootcause_verdict_tasks({"fixes": []}, {}, repo=tmp_path,
                                          skip_tools=True)
    assert res["taskCount"] == 0


# ── apply: valid / invalid ───────────────────────────────────────────────


def test_apply_records_valid_verdict(tmp_path):
    res = apply_rootcause_verdicts(
        [{"findingId": "F1", "rootCauseVerdict": "fixed-root-cause",
          "rootCauseRationale": "adds nonReentrant"}],
        output_dir=tmp_path,
    )
    assert res["appliedCount"] == 1
    assert res["verdicts"][0]["rootCauseVerdict"] == "fixed-root-cause"


def test_apply_skips_invalid_verdict(tmp_path):
    res = apply_rootcause_verdicts(
        [{"findingId": "F2", "rootCauseVerdict": "bogus"}],
        output_dir=tmp_path,
    )
    assert res["appliedCount"] == 0
    assert any("invalid verdict" in s["reason"] for s in res["skipped"])


# ── apply: never clobber an already-recorded verdict ─────────────────────


def test_apply_reapply_is_skipped(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "fixed-root-cause"}],
                             output_dir=tmp_path)
    res = apply_rootcause_verdicts([{"findingId": "F1",
                                     "rootCauseVerdict": "symptom-only"}],
                                   output_dir=tmp_path)
    assert res["appliedCount"] == 0
    assert any("already recorded" in s["reason"] for s in res["skipped"])


def test_apply_reapply_preserves_original_value(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "fixed-root-cause"}],
                             output_dir=tmp_path)
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "symptom-only"}],
                             output_dir=tmp_path)
    overlay = json.loads((tmp_path / "rootcause-verdicts.json").read_text())
    v = next(v for v in overlay["verdicts"] if v["findingId"] == "F1")
    assert v["rootCauseVerdict"] == "fixed-root-cause"


# ── apply: durable overlay + fresh first run ─────────────────────────────


def test_apply_writes_durable_overlay(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "symptom-only"}],
                             output_dir=tmp_path)
    overlay = json.loads((tmp_path / "rootcause-verdicts.json").read_text())
    assert overlay["verdicts"][0]["findingId"] == "F1"


def test_apply_missing_overlay_records_verdict(tmp_path):
    res = apply_rootcause_verdicts([{"findingId": "F1",
                                     "rootCauseVerdict": "symptom-only"}],
                                   output_dir=tmp_path)
    assert res["appliedCount"] == 1


def test_apply_missing_overlay_writes_file(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "symptom-only"}],
                             output_dir=tmp_path)
    assert (tmp_path / "rootcause-verdicts.json").is_file()


# ── apply: audit trail ───────────────────────────────────────────────────


def test_apply_audit_trail_retains_raw_proposals(tmp_path):
    apply_rootcause_verdicts([{"findingId": "F1",
                               "rootCauseVerdict": "symptom-only",
                               "rootCauseRationale": "only masks it"}],
                             output_dir=tmp_path)
    trail = json.loads(
        (tmp_path / "rootcause-verdicts-applied.json").read_text())
    assert trail["proposals"]["F1"]["rootCauseVerdict"] == "symptom-only"


# ── apply: corrupt overlay must not be clobbered (#1761) ─────────────────
#
# The corrupt branch RAISES (rather than returning a degraded result) because
# the MCP/CLI wrappers write this function's return value straight back over the
# overlay — only raising aborts that write. See _refuse_to_overwrite.

_CORRUPT = '{"verdicts": [ this is not valid json'


def _write_corrupt_overlay(tmp_path):
    overlay_path = tmp_path / "rootcause-verdicts.json"
    overlay_path.write_text(_CORRUPT)
    return overlay_path


def test_apply_corrupt_overlay_raises(tmp_path):
    _write_corrupt_overlay(tmp_path)
    with pytest.raises(ValueError):
        apply_rootcause_verdicts([{"findingId": "F1",
                                   "rootCauseVerdict": "fixed-root-cause"}],
                                 output_dir=tmp_path)


def test_apply_corrupt_overlay_preserves_original(tmp_path):
    overlay_path = _write_corrupt_overlay(tmp_path)
    with pytest.raises(ValueError):
        apply_rootcause_verdicts([{"findingId": "F1",
                                   "rootCauseVerdict": "fixed-root-cause"}],
                                 output_dir=tmp_path)
    # The corrupt original is preserved byte-for-byte, NOT clobbered.
    assert overlay_path.read_text() == _CORRUPT


def test_apply_corrupt_overlay_backs_up_corrupt_bytes(tmp_path):
    _write_corrupt_overlay(tmp_path)
    with pytest.raises(ValueError):
        apply_rootcause_verdicts([{"findingId": "F1",
                                   "rootCauseVerdict": "fixed-root-cause"}],
                                 output_dir=tmp_path)
    backup = tmp_path / "rootcause-verdicts.corrupt.json"
    assert backup.read_text() == _CORRUPT


def test_apply_non_object_overlay_raises(tmp_path):
    # Valid JSON, but a bare list at the top level is not an overlay object —
    # treat it as corruption rather than crashing on prior.get(...).
    (tmp_path / "rootcause-verdicts.json").write_text("[]")
    with pytest.raises(ValueError):
        apply_rootcause_verdicts([{"findingId": "F1",
                                   "rootCauseVerdict": "fixed-root-cause"}],
                                 output_dir=tmp_path)


def test_apply_non_object_overlay_preserves_original(tmp_path):
    overlay_path = tmp_path / "rootcause-verdicts.json"
    overlay_path.write_text("[]")
    with pytest.raises(ValueError):
        apply_rootcause_verdicts([{"findingId": "F1",
                                   "rootCauseVerdict": "fixed-root-cause"}],
                                 output_dir=tmp_path)
    assert overlay_path.read_text() == "[]"


# ── apply: graceful coercion of malformed inputs (never crash) ───────────


def test_apply_none_proposals_records_nothing(tmp_path):
    res = apply_rootcause_verdicts(None, output_dir=tmp_path)
    assert res["appliedCount"] == 0


def test_apply_non_list_proposals_records_nothing(tmp_path):
    res = apply_rootcause_verdicts("garbage", output_dir=tmp_path)
    assert res["appliedCount"] == 0


def test_apply_proposals_dict_with_non_dict_value_skipped(tmp_path):
    res = apply_rootcause_verdicts({"F1": "not-a-dict"}, output_dir=tmp_path)
    assert res["appliedCount"] == 0


def test_apply_list_with_non_dict_entries_ignored(tmp_path):
    # Junk rows are dropped; the one well-formed row still applies.
    res = apply_rootcause_verdicts(
        [None, 5, "x",
         {"findingId": "F1", "rootCauseVerdict": "symptom-only"}],
        output_dir=tmp_path,
    )
    assert res["appliedCount"] == 1


def test_apply_overlay_with_non_list_verdicts_does_not_crash(tmp_path):
    # A valid overlay object whose ``verdicts`` is not a list carries nothing
    # recoverable; it is coerced to empty rather than crashing on iteration.
    (tmp_path / "rootcause-verdicts.json").write_text('{"verdicts": "oops"}')
    res = apply_rootcause_verdicts([{"findingId": "F1",
                                     "rootCauseVerdict": "symptom-only"}],
                                   output_dir=tmp_path)
    assert res["appliedCount"] == 1
