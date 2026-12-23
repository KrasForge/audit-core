"""Library math against exact arithmetic: what is selected, judged and run."""

from __future__ import annotations

import re
import shutil
from fractions import Fraction
from pathlib import Path

import pytest

from audit_core.phases.p5_dynamic_analysis import math_reference as mr
from audit_core.phases.p5_dynamic_analysis.math_reference import (
    Result,
    check,
    parse_results,
    select,
)
from audit_core.phases.p5_dynamic_analysis.reference_differential import run_reference_differential
from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
    ingest_candidates,
)
from audit_core.render import render

INTEGERS = """\
pragma solidity ^0.8.13;
library M {
    function sqrt(uint256 x) internal pure returns (uint256 r) {
        assembly { if iszero(x) { stop() } }
        r = x;
        uint256 y = x / 2 + 1;
        while (y < r) { r = y; y = (x / y + y) / 2; }
    }
    function mulDiv(uint256 a, uint256 b, uint256 c) internal pure returns (uint256) {
        return a / c * b;
    }
    function divUp(uint256 a, uint256 b) internal pure returns (uint256) {
        return a == 0 ? 0 : (a - 1) / b + 1;
    }
    function log_2(uint256 x) internal pure returns (uint256) { return x << 64; }
    function max(uint256 a, uint256 b) private pure returns (uint256) { return a; }
    function hash(uint256 a) internal pure returns (uint256) { return a; }
}
"""

# A mantissa of up to 60 digits, kept as it was written: 1 and 10 * 10^-1 are one
# number in two encodings.
FLOATS = """\
pragma solidity ^0.8.13;
type Dec is int256;
library D {
    function encode(int256 m, int256 e) internal pure returns (Dec) {
        while (m >= 1e60 || m <= -1e60) { m /= 10; e++; }
        return Dec.wrap(m * 65536 + e + 32768);
    }
    function decode(Dec d) internal pure returns (int256 m, int256 e) {
        int256 raw = Dec.unwrap(d);
        e = raw & 65535;
        m = (raw - e) / 65536;
        e -= 32768;
    }
    function eq(Dec a, Dec b) internal pure returns (bool) {
        return Dec.unwrap(a) == Dec.unwrap(b);
    }
    function neg(Dec a) internal pure returns (Dec) {
        (int256 m, int256 e) = decode(a);
        return encode(-m, e);
    }
    function sqrt(Dec a) internal pure returns (Dec) { return a; }
}
"""


def _kinds(rows) -> dict[str, list[str]]:
    return {r.function: [p["kind"] for p in r.problems] for r in rows}


class TestSelection:
    def test_functions_whose_name_says_what_they_compute(self):
        (suite,) = select([("src/M.sol", INTEGERS)])
        assert [c.function for c in suite.cases] == ["sqrt", "mulDiv", "divUp", "log_2"]
        assert suite.cases[0].line == 3 and suite.libraries == (("src/M.sol", "M"),)

    def test_a_float_type_is_recognised_by_its_coders(self):
        (suite,) = select([("src/D.sol", FLOATS)])
        assert suite.float == mr.FloatFormat("Dec", "D.encode", "D.decode")
        assert {c.function: c.shape for c in suite.cases} == {
            "encode": "encode", "eq": "float", "neg": "float", "sqrt": "float"}

    def test_a_float_library_can_span_files(self):
        more = "import './D.sol'; library L { function ln(Dec a) public pure returns (Dec) {} }"
        (suite,) = select([("src/D.sol", FLOATS), ("src/L.sol", more)])
        assert suite.libraries == (("src/D.sol", "D"), ("src/L.sol", "L"))

    def test_two_libraries_of_one_name_stay_apart(self):
        suites = select([("a/M.sol", INTEGERS), ("b/M.sol", INTEGERS)])
        ids = [c.id for s in suites for c in s.cases]
        assert len(suites) == 2 and len(ids) == len(set(ids))

    def test_a_contract_is_left_to_the_authored_reference(self):
        assert select([("src/C.sol", INTEGERS.replace("library M", "contract M"))]) == []

    def test_the_inputs_are_the_same_every_time(self):
        assert select([("a.sol", FLOATS)]) == select([("a.sol", FLOATS)])


def _judged(source: str, function: str, answer) -> mr.MathLibraryCheck:
    """The check of *function* when it answers ``answer(*inputs)``."""
    (suite,) = select([("src/L.sol", source)])
    results = {(c.id, i): answer(*row) for c in suite.cases if c.function == function
               for i, row in enumerate(c.inputs)}
    return next(r for r in check(suite, results) if r.function == function)


class TestIntegers:
    def test_exact_and_one_unit_away_are_both_right(self):
        for off in (0, 1):
            row = _judged(INTEGERS, "divUp", lambda a, b, off=off: (
                Result("ok", (-(-a // b) + off,)) if b else Result("revert")))
            assert row.problems == [] and row.inputsRun > 100 and row.reverted

    def test_two_units_away_is_wrong_on_the_inputs_where_it_is(self):
        row = _judged(INTEGERS, "divUp", lambda a, b: (
            Result("ok", (-(-a // b) + 2 * (b == 1),)) if b else Result("revert")))
        assert [(p["kind"], p["count"] > 0) for p in row.problems] == [("wrong-value", True)]

    def test_wrong_almost_everywhere_is_another_function(self):
        row = _judged(INTEGERS, "log_2", lambda x: Result("ok", (x << 64 & (1 << 255) - 1,)))
        assert row.problems == [] and "another scale" in row.notComparable

    def test_an_empty_answer_is_the_end_of_the_transaction(self):
        row = _judged(INTEGERS, "sqrt", lambda x: (
            Result("ok", (mr.isqrt(x),)) if x else Result("empty")))
        assert [(p["kind"], p["input"]) for p in row.problems] == [("no-result", "0")]


class TestExactFunctions:
    def test_root_and_logarithm_have_more_digits_than_any_format(self):
        two = mr._root(Fraction(2))
        assert abs(two * two - 2) < Fraction(1, 10**100)
        assert abs(mr._root(Fraction(1, 10**3000)) * 10**1500 - 1) < Fraction(1, 10**100)
        assert mr._ln(Fraction(1)) == 0
        assert str(mr._decimal(mr._ln(Fraction(10)))).startswith("2.302585092994045684")

    @pytest.mark.parametrize("call", [
        lambda: mr._root(Fraction(-1)), lambda: mr._ln(Fraction(0)),
        lambda: mr._quotient(Fraction(1), Fraction(0)), lambda: mr._log(2)(0)])
    def test_no_value(self, call):
        with pytest.raises(mr.NoValue):
            call()


def test_nothing_ran_is_not_a_pass(tmp_path):
    result = run_reference_differential(tmp_path, [("src/M.sol", INTEGERS)], execute=False)
    assert {r.inputsRun for r in result.libraries} == {0}
    assert result.librarySkippedReason == "suite not executed"
    assert "not run" in render("reference-differential.json", result.to_dict())
    assert (tmp_path / "test/audit-core/MathReference0.t.sol").is_file()


def test_an_old_pragma_is_left_alone(tmp_path):
    result = run_reference_differential(
        tmp_path, [("src/M.sol", INTEGERS.replace("^0.8.13", "^0.6.12"))], execute=False)
    assert result.libraries == [] and "predates 0.8" in result.librarySkippedReason


def test_another_target_is_not_checked(tmp_path):
    result = run_reference_differential(
        tmp_path, [("src/M.sol", INTEGERS)], target_name="Vault", execute=False)
    assert result.libraries == []


def test_output_that_is_not_ours_is_ignored():
    text = "  MATHREF|M_sqrt_0|3|ok|0x" + f"{7:064x}" + "\nMATHREF|M_sqrt_0|x|ok|0x\n[PASS] test()"
    assert parse_results(text) == {("M_sqrt_0", 3): Result("ok", (7,))}


def _project(tmp_path: Path, **sources: str) -> tuple[Path, list[tuple[str, str]]]:
    std = Path.home() / ".foundry/forge-std-cache/src"
    if shutil.which("forge") is None or not std.is_dir():
        pytest.skip("needs forge and a cached forge-std")
    repo = tmp_path / "p"
    (repo / "src").mkdir(parents=True)
    shutil.copytree(std, repo / "lib/forge-std/src")
    (repo / "foundry.toml").write_text('[profile.default]\nsrc = "src"\nlibs = ["lib"]\n')
    for name, text in sources.items():
        (repo / f"src/{name}.sol").write_text(text)
    return repo, [(f"src/{n}.sol", t) for n, t in sources.items()]


def test_the_planted_bugs_are_found_by_running_them(tmp_path):
    repo, sources = _project(tmp_path, M=INTEGERS, D=FLOATS)
    result = run_reference_differential(repo, sources)
    assert result.librarySkippedReason == ""
    by_library = {
        lib: _kinds([r for r in result.libraries if r.library == lib]) for lib in ("M", "D")}
    assert by_library["M"] == {
        "sqrt": ["no-result"], "mulDiv": ["wrong-value"], "divUp": [], "log_2": []}
    assert by_library["D"] == {
        "encode": [], "eq": ["wrong-answer"], "neg": [],
        "sqrt": ["answer-without-value", "wrong-value"]}

    text = render("reference-differential.json", result.to_dict())
    assert "| M.sqrt | src/M.sol:3 |" in text and "`stop()`" in text


def test_a_suite_that_does_not_build_is_taken_away(tmp_path):
    repo, sources = _project(tmp_path, M=INTEGERS)
    (repo / "src/Broken.sol").write_text("contract {")
    result = run_reference_differential(repo, sources)
    assert "build failure" in result.librarySkippedReason
    assert not list((repo / "test/audit-core").glob("MathReference*"))


def test_a_problem_becomes_an_exploit_candidate():
    found = {"status": "no-target", "libraries": [{
        "function": "sqrt", "library": "M", "file": "src/M.sol", "line": 3, "problems": [
            {"kind": "no-result", "note": "ends the transaction", "input": "0",
             "got": "nothing", "expected": "0"}]}, {"function": "max", "problems": []}]}
    (candidate,) = ingest_candidates({}, {}, reference_differential=found)
    assert candidate.title == "Math library M.sqrt(): no-result"
    assert re.search(r"src/M\.sol:3 .*Input 0 gives nothing", candidate.attackPath)
