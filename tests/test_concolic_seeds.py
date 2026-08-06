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
    build_concolic_seeds,
    constraints_for,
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

    def test_no_coverage_dashboard_skips_with_the_command_to_run(self) -> None:
        r = build_concolic_seeds(None, SOURCES)
        assert r.status == "skipped"
        assert "Run coverage-dashboard" in r.skippedReason

    def test_no_gaps_says_the_campaign_bounds_the_claim(self) -> None:
        r = build_concolic_seeds({"zeroCoverageFunctions": []}, SOURCES)
        assert r.status == "skipped"
        assert "a suite that never ran reports no gaps either" in r.skippedReason

    def test_unreached_but_unsolvable_functions_say_why(self) -> None:
        r = build_concolic_seeds({"zeroCoverageFunctions": ["guarded"]}, SOURCES)
        assert r.status == "skipped"
        assert "need a handler, not a seed" in r.skippedReason


class TestShell:
    def test_it_writes_the_artifact(self, tmp_path: Path) -> None:
        run_concolic_seeds(COVERAGE, SOURCES, coverage_history=PLATEAU,
                           output_dir=tmp_path)
        assert (tmp_path / "concolic-seeds.json").is_file()

    def test_malformed_input_does_not_crash(self) -> None:
        for bad in (None, {}, {"zeroCoverageFunctions": "nope"}):
            assert build_concolic_seeds(bad, SOURCES).status == "skipped"
        assert build_concolic_seeds(COVERAGE, None).status == "skipped"
        assert build_concolic_seeds(COVERAGE, [("x.sol", None)]).status == "skipped"
