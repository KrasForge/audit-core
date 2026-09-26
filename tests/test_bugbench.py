"""Scoring against real labelled bugs. (#3305)

The tests that matter most here are the ones about what the scorer *refuses* to
claim: a weak match must not be counted, an unrun target must not read as 0%
recall, and recall must come out as a range whenever anything is pending. Get
those wrong and the benchmark becomes the next thing reporting a confident
number that means nothing — which is the whole complaint against
`detector_benchmark`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.bugbench import (
    MATCH_LOCUS,
    MATCH_SYMBOL,
    MATCH_WEAK,
    LabelledBug,
    aggregate,
    bug_locus,
    collect_findings,
    identifiers,
    load_corpus,
    load_ground_truth,
    match_strength,
    run_bugbench,
    score_target,
)


def _bug(bug_id: str, description: str, category: str = "L") -> LabelledBug:
    return LabelledBug(
        target="t", bugId=bug_id, category=category, severity="H",
        description=description,
    )


USDT_BUG = _bug(
    "H-01",
    "TokenHandler.safeTransferOut does not work on non-standard compliant "
    "tokens like USDT",
)
REENTRANCY_BUG = _bug("H-02", "Re-entrancy bug allows inflating balance")
SPEC_BUG = _bug("M-01", "Inconsistent usage of applyInterest", category="S")


class TestLocusExtraction:
    def test_pulls_contract_and_function_from_a_qualified_name(self) -> None:
        assert bug_locus(USDT_BUG.description) == ("TokenHandler", "safeTransferOut")

    def test_falls_back_to_a_bare_call(self) -> None:
        assert bug_locus("redeemToken() can fail for certain tokens")[1] == "redeemToken"

    def test_prose_with_no_locus_yields_nothing(self) -> None:
        assert bug_locus("Re-entrancy bug allows inflating balance") == ("", "")

    def test_common_token_names_are_not_identifiers(self) -> None:
        """Matching on ERC20/USDT would make almost every finding match almost
        every bug."""
        assert "usdt" not in identifiers(USDT_BUG.description)
        assert "erc20" not in identifiers("ERC20 return values not checked")

    def test_a_camelcase_symbol_is_an_identifier(self) -> None:
        assert "safetransferout" in identifiers(USDT_BUG.description)


class TestMatchStrength:
    def test_contract_and_function_is_a_locus_match(self) -> None:
        finding = {
            "id": "F-1", "file": "contracts/TokenHandler.sol",
            "function": "safeTransferOut", "title": "unchecked transfer",
        }
        strength, evidence = match_strength(USDT_BUG, finding)
        assert strength == MATCH_LOCUS
        assert "safeTransferOut" in evidence

    def test_function_alone_is_a_symbol_match(self) -> None:
        finding = {"id": "F-1", "file": "contracts/Other.sol",
                   "function": "safeTransferOut"}
        assert match_strength(USDT_BUG, finding)[0] == MATCH_SYMBOL

    def test_mechanism_overlap_alone_is_only_weak(self) -> None:
        finding = {"id": "F-1", "title": "reentrancy in claim()",
                   "description": "external call before state update"}
        assert match_strength(REENTRANCY_BUG, finding)[0] == MATCH_WEAK

    def test_unrelated_finding_does_not_match(self) -> None:
        finding = {"id": "F-1", "title": "missing NatSpec", "description": "docs"}
        assert match_strength(USDT_BUG, finding) == ("", "")


class TestScoringRefusals:
    def test_a_weak_match_is_queued_not_scored(self) -> None:
        """Counting it silently is exactly how a benchmark starts reporting a
        confident number that means nothing."""
        finding = {"id": "F-1", "title": "reentrancy in claim()", "tool": "reentrancy"}
        score = score_target([REENTRANCY_BUG], [finding])
        assert score["matches"] == []
        assert [m["bugId"] for m in score["adjudicationQueue"]] == ["H-02"]
        assert score["byClass"]["L"] == {"total": 1, "hit": 0, "pending": 1}

    def test_recall_is_a_range_while_anything_is_pending(self) -> None:
        finding = {"id": "F-1", "title": "reentrancy in claim()"}
        agg = aggregate([score_target([REENTRANCY_BUG], [finding])])
        assert agg["lClassRecallLowerPct"] == 0.0
        assert agg["lClassRecallUpperPct"] == 100.0
        assert any("RANGE" in n for n in agg["notes"])

    def test_a_strong_match_is_scored(self) -> None:
        finding = {
            "id": "F-1", "file": "contracts/TokenHandler.sol",
            "function": "safeTransferOut", "tool": "erc20-scan",
        }
        score = score_target([USDT_BUG], [finding])
        assert [m["bugId"] for m in score["matches"]] == ["H-01"]
        assert score["adjudicationQueue"] == []

    def test_the_strongest_match_wins(self) -> None:
        """One finding must not claim a bug on weak evidence while a stronger
        candidate exists."""
        weak = {"id": "F-weak", "title": "non-standard token handling"}
        strong = {
            "id": "F-strong", "file": "contracts/TokenHandler.sol",
            "function": "safeTransferOut",
        }
        score = score_target([USDT_BUG], [weak, strong])
        assert score["matches"][0]["findingId"] == "F-strong"


class TestAttributionAndBudget:
    def test_attribution_names_the_tool(self) -> None:
        finding = {
            "id": "F-1", "file": "contracts/TokenHandler.sol",
            "function": "safeTransferOut", "tool": "erc20-scan",
        }
        assert score_target([USDT_BUG], [finding])["attribution"] == {
            "erc20-scan": ["H-01"],
        }

    def test_a_finding_with_no_tool_is_marked_unattributed(self) -> None:
        finding = {"id": "F-1", "file": "contracts/TokenHandler.sol",
                   "function": "safeTransferOut"}
        assert "unattributed" in score_target([USDT_BUG], [finding])["attribution"]

    def test_unmatched_findings_are_the_false_positive_budget(self) -> None:
        """Recall alone is gameable by reporting everything."""
        findings = [{"id": f"F-{i}", "title": "noise"} for i in range(9)] + [
            {"id": "F-hit", "file": "contracts/TokenHandler.sol",
             "function": "safeTransferOut"},
        ]
        agg = aggregate([score_target([USDT_BUG], findings)])
        assert agg["unmatchedFindings"] == 9
        assert agg["falsePositiveBudgetPct"] == 90.0

    def test_the_budget_is_not_called_a_count_of_errors(self) -> None:
        agg = aggregate([score_target([USDT_BUG], [{"id": "F-1", "title": "x"}])])
        assert any("not a count of errors" in n for n in agg["notes"])


class TestBothDirectionsRecorded:
    def test_a_bug_nothing_matched_is_listed(self) -> None:
        score = score_target([USDT_BUG], [{"id": "F-1", "title": "unrelated"}])
        assert [b["bugId"] for b in score["unmatchedBugs"]] == ["H-01"]

    def test_a_finding_nothing_matched_is_listed(self) -> None:
        score = score_target([USDT_BUG], [{"id": "F-1", "title": "unrelated"}])
        assert [f["findingId"] for f in score["unmatchedFindings"]] == ["F-1"]

    def test_s_class_bugs_are_counted_separately(self) -> None:
        """L-class is the honest denominator; scoring against all bugs would hide
        that S-class is out of the automated surface's reach by construction."""
        score = score_target([USDT_BUG, SPEC_BUG], [{"id": "F-1", "title": "x"}])
        assert score["byClass"]["S"]["total"] == 1
        agg = aggregate([score])
        assert agg["lClassTotal"] == 1
        assert agg["bugsTotal"] == 2


class TestUnrunTargets:
    def _corpus(self, tmp_path: Path) -> Path:
        gt = tmp_path / "gt"
        gt.mkdir()
        (gt / "003_x.json").write_text(json.dumps({
            "target": "003_x",
            "bugs": [{"bugId": "H-01", "category": "L",
                      "description": "Vault.deposit mis-credits"}],
        }))
        (gt / "004_y.json").write_text(json.dumps({
            "target": "004_y",
            "bugs": [{"bugId": "H-01", "category": "L",
                      "description": "Pool.swap rounding"}],
        }))
        return gt

    def test_an_unrun_target_is_not_scored_as_zero_recall(self, tmp_path: Path) -> None:
        gt = self._corpus(tmp_path)
        out = tmp_path / "runs" / "003_x" / "p4_manual_review"
        out.mkdir(parents=True)
        (out / "findings.json").write_text(json.dumps({"findings": [
            {"id": "F-1", "file": "src/Vault.sol", "function": "deposit",
             "lane": "accounting"},
        ]}))

        result = run_bugbench(gt, {"003_x": tmp_path / "runs" / "003_x"})

        assert result["notScored"] == ["004_y"]
        assert result["summary"]["lClassTotal"] == 1  # only the scored target
        assert result["summary"]["lClassRecallLowerPct"] == 100.0
        assert any("unmeasured, not missed" in n for n in result["summary"]["notes"])

    def test_no_targets_at_all_says_not_measured(self, tmp_path: Path) -> None:
        result = run_bugbench(self._corpus(tmp_path), {})
        assert result["summary"]["targets"] == 0
        assert any("not measured" in n for n in result["summary"]["notes"])

    def test_writes_the_artifact(self, tmp_path: Path) -> None:
        gt = self._corpus(tmp_path)
        out = tmp_path / "out"
        run_bugbench(gt, {}, output_dir=out)
        assert json.loads((out / "bugbench.json").read_text())["summary"]


class TestFindingCollection:
    def test_reads_findings_nested_under_runs(self, tmp_path: Path) -> None:
        """static-analysis.json nests each producer's findings under `runs[]`.
        Reading only the top-level key scored every run as zero findings — a 0%
        recall for a pipeline that emitted hundreds."""
        p3 = tmp_path / "p3_automated_triage"
        p3.mkdir(parents=True)
        (p3 / "static-analysis.json").write_text(json.dumps({
            "runs": [
                {"tool": "dos-scan", "findings": [{"id": "D-1", "title": "loop"}]},
                {"tool": "oracle-scan", "findings": [{"id": "O-1", "title": "spot"}]},
            ],
        }))
        rows = collect_findings(tmp_path)
        assert {r["id"] for r in rows} == {"D-1", "O-1"}
        assert {r["tool"] for r in rows} == {"dos-scan", "oracle-scan"}

    def test_absent_artifacts_degrade_to_nothing(self, tmp_path: Path) -> None:
        assert collect_findings(tmp_path) == []


class TestGroundTruthLoading:
    def test_loads_a_real_corpus_file_shape(self, tmp_path: Path) -> None:
        path = tmp_path / "003_marginswap.json"
        path.write_text(json.dumps({
            "target": "003_marginswap",
            "bugs": [
                {"bugId": "H-01", "category": "L",
                 "description": "Re-entrancy bug allows inflating balance",
                 "reference": "https://code4rena.com/reports/x"},
                {"bugId": "H-02", "category": "S",
                 "description": "Missing fromToken != toToken check"},
            ],
        }))
        bugs = load_ground_truth(path)
        assert [b.bugId for b in bugs] == ["H-01", "H-02"]
        assert bugs[0].generic_reachable is True
        assert bugs[1].generic_reachable is False

    def test_a_malformed_file_degrades_to_empty(self, tmp_path: Path) -> None:
        path = tmp_path / "bad.json"
        path.write_text("{not json")
        assert load_ground_truth(path) == []

    def test_corpus_loads_by_target_name(self, tmp_path: Path) -> None:
        (tmp_path / "a.json").write_text(json.dumps({
            "target": "003_x", "bugs": [{"bugId": "H-01", "category": "L",
                                         "description": "x"}],
        }))
        assert list(load_corpus(tmp_path)) == ["003_x"]


# ── probability threshold sweep (#3879) ──────────────────────────────────


def test_threshold_sweep_rows_partition_findings():
    from audit_core.bugbench import threshold_sweep

    findings = [
        {"title": "a", "file": "x.sol", "line": 1, "jevProbability": 0.9},
        {"title": "b", "file": "x.sol", "line": 2, "jevProbability": 0.4},
        {"title": "c", "file": "x.sol", "line": 3},
    ]
    rows = threshold_sweep([([], findings)], "jevProbability")
    assert [r["threshold"] for r in rows] == [0.3, 0.5, 0.7]
    for r in rows:
        assert r["findingsKept"] + r["findingsDropped"] + r["unscored"] == 3
        assert r["unscored"] == 1
    assert rows[0]["findingsDropped"] == 0 and rows[1]["findingsDropped"] == 1


def test_run_bugbench_without_flag_has_no_sweep(tmp_path):
    from audit_core.bugbench import run_bugbench

    gt = tmp_path / "gt"
    gt.mkdir()
    res = run_bugbench(gt, {})
    assert "thresholdSweep" not in res["summary"]
    res2 = run_bugbench(gt, {}, probability_field="jevProbability")
    assert len(res2["summary"]["thresholdSweep"]) == 3
