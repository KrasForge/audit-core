"""Tests for the Phase-6 self-refutation prepare/apply pass. (#1976)"""

from __future__ import annotations

import json

import pytest

from audit_core.phases.p6_exploit_development.refutation_proposals import (
    apply_refutation_verdicts,
    prepare_refutation_tasks,
)

VALIDATED = {
    "findings": [{"id": "F-1", "title": "real bug"}],
    "discarded": [
        {"id": "C-9", "title": "reentrancy?", "reason": "guarded by nonReentrant"},
    ],
}

TRIAGED = {
    "findings": [
        {"id": "H-1", "title": "drain", "severity": "high"},              # not challenged
        {"id": "L-2", "title": "stale rate", "severity": "low"},          # downgraded
        {"id": "M-3", "title": "admin freeze", "severity": "medium",
         "designVsImpl": "documented-design"},                            # downgraded
        {"id": "M-4", "title": "transform theft", "severity": "medium",
         "conditions": "argued economically backwards — griefing only"},  # benign
    ],
}

TEST_RESULTS_GREEN = {
    "testRuns": [{"tool": "foundry", "result": "pass"}],
    "violations": [],
}


class TestPrepare:
    def test_challenges_each_safe_conclusion(self):
        res = prepare_refutation_tasks(VALIDATED, TRIAGED, TEST_RESULTS_GREEN)
        by_kind = {}
        for t in res["tasks"]:
            by_kind.setdefault(t["kind"], []).append(t["conclusionId"])
        assert "C-9" in by_kind["discarded"]
        assert "L-2" in by_kind["downgraded"]
        assert "M-3" in by_kind["downgraded"]
        assert "M-4" in by_kind["benign-argument"]
        assert "dynamic-analysis" in by_kind["vacuous-green"]

    def test_high_severity_not_challenged(self):
        res = prepare_refutation_tasks(VALIDATED, TRIAGED, {})
        ids = {t["conclusionId"] for t in res["tasks"]}
        assert "H-1" not in ids

    def test_green_run_only_challenged_when_zero_violations(self):
        res = prepare_refutation_tasks({}, {}, {
            "testRuns": [{"tool": "foundry"}],
            "violations": [{"property": "x"}],
        })
        assert all(t["kind"] != "vacuous-green" for t in res["tasks"])

    def test_empty_inputs(self):
        res = prepare_refutation_tasks({}, {}, {})
        assert res["taskCount"] == 0 and res["tasks"] == []

    def test_task_carries_claim_and_instructions(self):
        res = prepare_refutation_tasks(VALIDATED, {}, {})
        t = next(t for t in res["tasks"] if t["conclusionId"] == "C-9")
        assert "guarded by nonReentrant" in t["claim"]
        assert "falsify" in t["instructions"].lower()


class TestApply:
    def test_records_and_flags_refuted(self, tmp_path):
        out = apply_refutation_verdicts(
            [
                {"conclusionId": "L-2", "refuted": True,
                 "rationale": "cross-chain replay makes it High",
                 "attackPath": "sign→replay→withdraw", "proposedSeverity": "High"},
                {"conclusionId": "C-9", "refuted": False, "rationale": "guard holds"},
            ],
            output_dir=tmp_path,
        )
        assert out["appliedCount"] == 2
        refuted_ids = {v["conclusionId"] for v in out["refuted"]}
        assert refuted_ids == {"L-2"}
        # persisted overlay + audit trail
        assert (tmp_path / "refutations.json").exists()
        assert (tmp_path / "refutations-applied.json").exists()

    def test_never_overwrites_existing_verdict(self, tmp_path):
        apply_refutation_verdicts(
            [{"conclusionId": "L-2", "refuted": True, "rationale": "first"}],
            output_dir=tmp_path,
        )
        out = apply_refutation_verdicts(
            [{"conclusionId": "L-2", "refuted": False, "rationale": "second"}],
            output_dir=tmp_path,
        )
        assert out["skipped"][0]["reason"] == "verdict already recorded"
        rec = next(v for v in out["verdicts"] if v["conclusionId"] == "L-2")
        assert rec["rationale"] == "first"        # original preserved

    def test_missing_refuted_skipped(self, tmp_path):
        out = apply_refutation_verdicts(
            [{"conclusionId": "X", "rationale": "no verdict"}], output_dir=tmp_path,
        )
        assert out["appliedCount"] == 0
        assert "missing 'refuted'" in out["skipped"][0]["reason"]

    def test_malformed_proposals_do_not_crash(self, tmp_path):
        out = apply_refutation_verdicts(None, output_dir=tmp_path)
        assert out["appliedCount"] == 0

    def test_corrupt_overlay_raises_not_clobbers(self, tmp_path):
        (tmp_path / "refutations.json").write_text("{not json")
        with pytest.raises(ValueError):
            apply_refutation_verdicts(
                [{"conclusionId": "L-2", "refuted": True}], output_dir=tmp_path,
            )
        # the corrupt bytes were backed up, not lost
        assert (tmp_path / "refutations.corrupt.json").exists()

    def test_string_bool_coerced(self, tmp_path):
        out = apply_refutation_verdicts(
            [{"conclusionId": "L-2", "refuted": "true", "rationale": "r"}],
            output_dir=tmp_path,
        )
        assert out["refuted"] and out["refuted"][0]["refuted"] is True


def test_prepare_writes_artifact(tmp_path):
    prepare_refutation_tasks(VALIDATED, TRIAGED, TEST_RESULTS_GREEN, output_dir=tmp_path)
    data = json.loads((tmp_path / "refutation-tasks.json").read_text())
    assert data["taskCount"] >= 4
