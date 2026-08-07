"""Concolic seeds past the fuzzer's coverage wall (#3367 / #2112).

`concolic.py` modelled the fuzz-then-solve loop and was imported by nothing, so
a campaign that stalled in front of a magic-value guard reported "no violations"
from where it stood and the code behind the guard was never executed.

Two properties carry this module. A guard that no input satisfies is a finding
about the contract, not a solver failure. And "nobody measured whether the
fuzzer plateaued" is a third state, distinct from both "it plateaued" and "it is
still growing" — collapsing it would let an unmeasured campaign read as a
finished one.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from audit_core.phases.p5_dynamic_analysis.concolic_seeds import (
    CoverageSource,
    build_concolic_seeds,
    constraints_for,
    coverage_sources,
    measurement_id,
    record_observation,
    resolve_uncovered,
    run_concolic_seeds,
    uncovered_functions,
)

SOURCE = ("src/Vault.sol", """
contract Vault {
    address owner;

    // The fuzzer will not stumble onto 0x12345678 by chance.
    function claim(uint256 magic) external {
        require(magic == 305419896);
        _pay();
    }

    function withdraw(uint256 amount) external {
        require(amount > 1000);
        _pay();
    }

    // No uint256 is above 2**256, so nothing reaches the body.
    function unreachable(uint256 x) external {
        require(x > 115792089237316195423570985008687907853269984665640564039457584007913129639935);
        _pay();
    }

    // Compared against a variable, not a literal: no constant to solve for.
    function guarded(address who) external {
        require(who == owner);
    }

    function interfaceOnly(uint256 a) external;
}
""")
SOURCES = [SOURCE]
COVERAGE = {"zeroCoverageFunctions": [
    "Vault.claim", "withdraw", "unreachable", "guarded",
]}
PLATEAU = [10, 20, 20, 20]


class TestInputs:
    def test_both_dashboard_shapes_are_read(self) -> None:
        assert uncovered_functions({"zeroCoverageFunctions": ["a"]}) == ["a"]
        assert uncovered_functions({"uncovered": [{"function": "b"}]}) == ["b"]
        assert uncovered_functions({"uncovered": ["c"]}) == ["c"]

    def test_only_guards_against_a_literal_become_constraints(self) -> None:
        got = {c.var for c in constraints_for(SOURCES, uncovered_functions(COVERAGE))}
        assert got == {"magic", "amount", "x"}
        # `who == owner` has no constant witness, so it is not a candidate.
        assert "who" not in got

    def test_a_body_less_declaration_is_not_scanned(self) -> None:
        cs = constraints_for(SOURCES, ["interfaceOnly"])
        assert cs == []


class TestSolving:
    def test_a_magic_value_guard_is_solved_exactly(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU)
        assert r.status == "run"
        by_var = {s.var: s.value for s in r.seeds}
        assert by_var["magic"] == "305419896"

    def test_a_strict_bound_is_solved_just_past_it(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU)
        by_var = {s.var: s.value for s in r.seeds}
        assert by_var["amount"] == "1001"

    def test_an_unsatisfiable_guard_is_a_finding_not_a_failure(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU)
        assert [b.branch.split(":")[1] for b in r.deadBranches] == ["unreachable"]
        assert "unreachable code" in r.deadBranches[0].reason


class TestHonestAbsence:
    def test_no_history_is_its_own_state_not_a_plateau_and_not_growth(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES)
        assert r.status == "no-history"
        assert r.seeds == []
        assert "NOT the same as" in r.skippedReason
        # The candidates are still reported, so a caller knows what supplying a
        # history would buy.
        assert r.candidateBranches

    def test_a_still_growing_campaign_is_not_solved_yet(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES, coverage_history=[10, 20, 30, 40])
        assert r.status == "still-growing"
        assert r.plateaued is False
        assert r.seeds == []

    def test_no_coverage_source_skips_with_the_command_to_run(self) -> None:
        # It used to name coverage-dashboard, which is a phase-8 tool this
        # phase-5 producer can never wait for. It names the phase-3 producer
        # that actually measures the unreached set. (#3432)
        r = build_concolic_seeds(None, SOURCES)
        assert r.status == "skipped"
        assert "run coverage-analysis (phase 3)" in r.skippedReason
        assert r.coverageSourcesSeen == ["coverage-dashboard"]

    def test_no_gaps_says_the_campaign_bounds_the_claim(self) -> None:
        r = build_concolic_seeds({"zeroCoverageFunctions": []}, SOURCES)
        assert r.status == "skipped"
        assert "a suite that never ran reports no gaps either" in r.skippedReason

    def test_unreached_but_unsolvable_functions_say_why(self) -> None:
        r = build_concolic_seeds({"zeroCoverageFunctions": ["guarded"]}, SOURCES)
        assert r.status == "skipped"
        assert "need a handler, not a seed" in r.skippedReason


class TestReachableInAnOrderedRun:
    """#3432 — the unreached set must come from an artefact p5 can actually see."""

    def test_the_p3_coverage_analysis_answers(self) -> None:
        r = build_concolic_seeds(
            None, SOURCES,
            fallback_coverage=[CoverageSource("coverage-analysis", COVERAGE, "m1")])
        assert r.status != "skipped"
        assert r.coverageSource == "coverage-analysis"

    def test_the_p4_review_workspace_nests_the_same_key(self) -> None:
        # The p8 dashboard reduces `coverageGaps.zeroCoverageFunctions`; reading
        # the workspace directly has to understand the same shape.
        workspace = {"coverageGaps": {"zeroCoverageFunctions": ["withdraw"]}}
        assert uncovered_functions(workspace) == ["withdraw"]
        r = build_concolic_seeds(
            None, SOURCES,
            fallback_coverage=[CoverageSource("review-workspace", workspace, "m1")])
        assert r.coverageSource == "review-workspace"

    def test_the_dashboard_still_wins_when_it_exists(self) -> None:
        r = build_concolic_seeds(
            COVERAGE, SOURCES,
            fallback_coverage=[CoverageSource(
                "coverage-analysis", {"zeroCoverageFunctions": ["withdraw"]}, "m1")])
        assert r.coverageSource == "coverage-dashboard"
        assert "Vault.claim" in r.uncoveredFunctions

    def test_a_present_but_empty_source_is_not_the_answer(self) -> None:
        # An empty zeroCoverageFunctions on a run that never measured reads
        # exactly like a fully covered target, so keep looking down the chain.
        functions, source = resolve_uncovered([
            CoverageSource("coverage-dashboard", {"zeroCoverageFunctions": []}),
            CoverageSource("coverage-analysis", COVERAGE, "m1"),
        ])
        assert source is not None and source.name == "coverage-analysis"
        assert functions

    def test_every_source_looked_at_is_recorded(self) -> None:
        r = build_concolic_seeds(
            None, SOURCES,
            fallback_coverage=[
                CoverageSource("coverage-analysis", None, ""),
                CoverageSource("review-workspace", None, ""),
            ])
        assert r.coverageSourcesSeen == [
            "coverage-dashboard", "coverage-analysis", "review-workspace"]

    def test_the_loader_walks_all_three_phases(self, tmp_path: Path) -> None:
        (tmp_path / "p3_automated_triage").mkdir(parents=True)
        (tmp_path / "p3_automated_triage" / "coverage-analysis.json").write_text(
            '{"zeroCoverageFunctions": ["withdraw"]}')
        got = coverage_sources(tmp_path, lambda p: None if not p.exists()
                               else __import__("json").loads(p.read_text()))
        by_name = {s.name: s for s in got}
        assert set(by_name) == {
            "coverage-dashboard", "coverage-analysis", "review-workspace"}
        assert by_name["coverage-analysis"].payload == {
            "zeroCoverageFunctions": ["withdraw"]}
        # A file that exists has an identity; one that does not has none, so it
        # can never be counted as a fresh measurement.
        assert by_name["coverage-analysis"].measurementId
        assert by_name["coverage-dashboard"].measurementId == ""


class TestTheCoverageSeriesIsAccumulated:
    """#3432 — nothing else records a per-round series, so this tool does."""

    def _obs(self, previous, uncovered, ident):
        from dataclasses import asdict
        return [
            asdict(o) for o in record_observation(
                previous, uncovered, CoverageSource("coverage-analysis", {}, ident))
        ]

    def test_the_first_measurement_is_the_baseline(self) -> None:
        [first] = record_observation(
            None, 4, CoverageSource("coverage-analysis", {}, "m1"))
        assert (first.uncovered, first.reached) == (4, 0)

    def test_a_fresh_measurement_extends_the_series(self) -> None:
        run1 = {"coverageObservations": self._obs(None, 4, "m1")}
        obs = record_observation(
            run1, 2, CoverageSource("coverage-analysis", {}, "m2"))
        assert [o.reached for o in obs] == [0, 2]

    def test_re_reading_an_unchanged_file_is_not_a_round(self) -> None:
        # This is the whole point of measurementId: a plateau inferred from a
        # round that never happened would solve prematurely and claim the
        # campaign was finished.
        run1 = {"coverageObservations": self._obs(None, 4, "m1")}
        obs = record_observation(
            run1, 4, CoverageSource("coverage-analysis", {}, "m1"))
        assert len(obs) == 1

    def test_re_measuring_and_finding_no_growth_IS_a_round(self) -> None:
        series: dict = {"coverageObservations": self._obs(None, 4, "m1")}
        for ident in ("m2", "m3", "m4"):
            series = {"coverageObservations": self._obs(series, 4, ident)}
        assert [o["reached"] for o in series["coverageObservations"]] == [0, 0, 0, 0]

    def test_an_accumulated_plateau_drives_the_solve(self) -> None:
        previous = {"coverageObservations": [
            {"measurementId": f"m{i}", "source": "coverage-analysis",
             "uncovered": 4, "reached": 0}
            for i in range(3)
        ]}
        r = build_concolic_seeds(
            None, SOURCES, previous=previous,
            fallback_coverage=[CoverageSource("coverage-analysis", COVERAGE, "m9")])
        assert r.status == "run"
        assert r.plateaued is True
        assert len(r.coverageObservations) == 4

    def test_too_short_a_series_still_says_how_far_along_it_is(self) -> None:
        r = build_concolic_seeds(
            COVERAGE, SOURCES,
            fallback_coverage=[CoverageSource("coverage-analysis", COVERAGE, "m1")])
        assert r.status == "no-history"
        assert "1 of the 3 measurements" in r.skippedReason
        assert "NOT the same as" in r.skippedReason
        # The observation is still recorded, so the NEXT run is one closer.
        assert len(r.coverageObservations) == 1

    def test_an_explicit_history_still_wins(self) -> None:
        r = build_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU)
        assert r.coverageHistory == PLATEAU


class TestShell:
    def test_the_measurement_id_tracks_the_write_time(self, tmp_path: Path) -> None:
        path = tmp_path / "coverage-analysis.json"
        assert measurement_id(path) == ""     # absent: no identity, no round
        path.write_text("{}")
        first = measurement_id(path)
        assert first
        import os
        os.utime(path, ns=(0, 0))
        assert measurement_id(path) != first

    def test_it_writes_the_artifact(self, tmp_path: Path) -> None:
        run_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU,
                           output_dir=tmp_path)
        assert (tmp_path / "concolic-seeds.json").is_file()

    def test_malformed_input_does_not_crash(self) -> None:
        for bad in (None, {}, {"zeroCoverageFunctions": "nope"}):
            assert build_concolic_seeds(bad, SOURCES).status == "skipped"
        assert build_concolic_seeds(COVERAGE, None).status == "skipped"
        assert build_concolic_seeds(COVERAGE, [("x.sol", None)]).status == "skipped"
