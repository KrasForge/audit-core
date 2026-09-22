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


class TestVacuousGreenNeedsAnExecutedRun:
    """A p5 campaign that produced NO result files is UNKNOWN, not a green. (#3799)

    `testRuns` rows were counted as executions, so an artefact whose own `notes`
    said "Collected from 0 result files ... Empty results are unknown, not a
    clean pass" became a `vacuous-green` task claiming "0 violations reported,
    called 'verified safe'" over 1563 configured/generated/pending inventory
    rows, none of which ran. The refutation lane is the one lane that attacks
    green claims, so a null presented as a green yields "I attacked the
    0-violation run and it held" over a campaign that never started.
    """

    NOTHING_RAN = {
        "testRuns": [
            {"tool": "echidna", "result": "configured",
             "notes": "5B fuzz campaign; resultsPath="},
            {"tool": "medusa", "result": "configured", "notes": ""},
            {"tool": "foundry-invariant", "result": "generated",
             "notes": "5B harness scaffold"},
            {"tool": "triage", "result": "pending", "notes": "5B triage"},
        ],
        "violations": [],
        "degraded": True,
        "notes": ("Collected from 0 result files. Violations: 0. Proven: 0. Test "
                  "runners did not execute (skipped/absent). Empty results are "
                  "unknown, not a clean pass."),
    }

    def _task(self, test_results):
        res = prepare_refutation_tasks({}, {}, test_results)
        return next((t for t in res["tasks"]
                     if t["conclusionId"] == "dynamic-analysis"), None)

    def test_no_executed_run_is_not_reported_as_a_green(self):
        t = self._task(self.NOTHING_RAN)
        assert t is not None, "the null must still be surfaced, not dropped"
        assert t["kind"] == "unknown-not-green"
        assert "verified safe" not in t["claim"]
        assert "UNKNOWN" in t["claim"]

    def test_unknown_task_does_not_ask_for_a_falsification(self):
        t = self._task(self.NOTHING_RAN)
        assert "not a safe conclusion to falsify" in t["instructions"].lower()

    def test_run_count_and_tools_are_not_taken_from_inventory_rows(self):
        # One echidna row actually ran; the other three are inventory. A
        # runCount of 4 and a tools list naming the runners that never
        # completed is what made the old task read as a broad clean sheet.
        mixed = {**self.NOTHING_RAN, "testRuns": [
            {"tool": "echidna", "result": "pass"},
            *self.NOTHING_RAN["testRuns"][1:],
        ]}
        t = self._task(mixed)
        assert t["kind"] == "vacuous-green"
        assert t["context"]["runCount"] == 1
        assert t["context"]["tools"] == ["echidna"]

    def test_unknown_task_carries_no_key_that_reads_as_a_run_tally(self):
        # 1563 inventory rows under the key `runCount` is read as a run tally
        # whatever the claim beside it says.
        t = self._task(self.NOTHING_RAN)
        assert "runCount" not in t["context"] and "tools" not in t["context"]
        assert t["context"]["executedRunCount"] == 0
        assert t["context"]["inventoryRowCount"] == 4
        assert t["context"]["toolsWithInventoryRowsOnly"] == [
            "echidna", "foundry-invariant", "medusa", "triage"]

    def test_p5_disclaimer_travels_with_the_task(self):
        t = self._task(self.NOTHING_RAN)
        assert t["context"]["degraded"] is True
        assert "0 result files" in t["context"]["p5Notes"]

    def test_a_real_executed_green_is_still_challenged(self):
        t = self._task({"testRuns": [{"tool": "foundry", "result": "pass"}],
                        "violations": []})
        assert t["kind"] == "vacuous-green"


class TestPocWaiversAreRefutable:
    """A graded finding shipped with no PoC is a safe conclusion. (#3800)

    `poc.notApplicableReason` is a typed field whose declared meaning is the
    claim -- "a runnable exploit is genuinely N/A for this finding" -- and the
    collector read only `discarded[]`, which a p6 run leaves empty. Six graded
    dismissals on one run produced zero tasks. Section 2 cannot cover it: it
    reads triaged-findings.json out of p7, which has not run at p6 time.
    """

    VALIDATED = {
        "discarded": [],
        "findings": [
            {"id": "CAND-003", "sourceId": "F-020", "severity": "high",
             "title": "oracle staleness",
             "poc": {"verified": False, "notApplicableReason":
                     "N/A-for-PoC: every path opens by instantiating a feed "
                     "malfunction, excluded by the rules of engagement"}},
            {"id": "CAND-013", "sourceId": "F-016", "severity": "low",
             "title": "confirmed defect, no impact today",
             "poc": {"verified": False, "notApplicableReason":
                     "N/A-for-PoC: defect confirmed live but no qualifying "
                     "impact reachable on the current on-chain configuration"}},
            # Graded, PoC-backed: nothing was concluded safe here.
            {"id": "CAND-001", "sourceId": "F-002", "severity": "high",
             "title": "real drain", "poc": {"verified": True,
                                            "notApplicableReason": ""}},
            # p4 suspicious site carried for traceability: never graded, so
            # there is no finding-level conclusion to attack.
            {"id": "CAND-042", "sourceId": "src/Liquidator.sol", "severity": "",
             "title": "KILL (negative result)",
             "poc": {"verified": False, "notApplicableReason":
                     "NOT A FINDING: unpromoted Phase-4 suspicious site, "
                     "carried for traceability only. No severity assigned"}},
        ],
    }

    def test_graded_waivers_become_tasks(self):
        res = prepare_refutation_tasks(self.VALIDATED, {}, {})
        waived = {t["conclusionId"]: t for t in res["tasks"]
                  if t["kind"] == "poc-not-applicable"}
        assert set(waived) == {"CAND-003", "CAND-013"}
        assert "feed malfunction" in waived["CAND-003"]["claim"]
        assert waived["CAND-003"]["locus"] == "F-020"

    def test_ungraded_waiver_is_skipped_but_counted_in_notes(self):
        res = prepare_refutation_tasks(self.VALIDATED, {}, {})
        assert "CAND-042" not in {t["conclusionId"] for t in res["tasks"]}
        assert "1 ungraded record(s)" in res["notes"]

    def test_poc_backed_finding_is_not_challenged(self):
        res = prepare_refutation_tasks(self.VALIDATED, {}, {})
        assert "CAND-001" not in {t["conclusionId"] for t in res["tasks"]}

    def test_empty_discarded_list_no_longer_means_no_dismissals(self):
        # The whole point: `discarded[]` is empty and tasks are still produced.
        assert self.VALIDATED["discarded"] == []
        res = prepare_refutation_tasks(self.VALIDATED, {}, {})
        assert res["taskCount"] == 2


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
