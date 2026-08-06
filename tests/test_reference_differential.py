"""Reference-implementation differential: the oracle is the other impl (#3371).

Nothing reimplemented the target's arithmetic against an independent oracle, so
the nonlinear/rounding math every derived invariant structurally misses was
unchecked. These hold the lane to selecting the right fragment, reporting the
rest, and never calling an unwritten reference "no divergence".
"""

from __future__ import annotations

import json

from audit_core.phases.p5_dynamic_analysis.reference_differential import (
    REFERENCE_NAME,
    RESULTS_NAME,
    SUITE_NAME,
    Observation,
    diff_vectors,
    generate_reference_stub,
    generate_vector_suite,
    parse_reference,
    parse_vectors,
    run_reference_differential,
    select_math_functions,
    select_target,
)

MATH = """
pragma solidity ^0.8.0;
contract Math {
    uint256 public total;
    function mulDiv(uint256 a, uint256 b, uint256 d) external pure returns (uint256) {
        return a * b / d;
    }
    function previewRedeem(uint256 shares) public view returns (uint256) {
        return shares * total / 1e18;
    }
    function bump(uint256 a) external returns (uint256) { total += a; return total; }
    function pay(address to, uint256 a) external pure returns (uint256) { return a; }
    function quoteVia(uint256 a) external view returns (uint256) {
        return IOracle(msg.sender).transferFrom(a);
    }
    function _hidden(uint256 a) internal pure returns (uint256) { return a; }
    function pair(uint256 a) external pure returns (uint256, uint256) { return (a, a); }
}
"""


class TestSelection:
    def test_the_pure_numeric_fragment_is_kept(self):
        fragment, _out = select_math_functions(MATH, "Math")
        assert {f.name for f in fragment} == {"mulDiv", "previewRedeem"}

    def test_the_most_math_heavy_function_ranks_first(self):
        fragment, _out = select_math_functions(MATH, "Math")
        assert fragment[0].name == "previewRedeem"

    def test_a_state_changing_function_is_reported_out_of_fragment(self):
        _fragment, out = select_math_functions(MATH, "Math")
        reason = next(o["reason"] for o in out if o["function"] == "bump")
        assert "state-changing" in reason

    def test_an_externally_calling_function_is_reported_out_of_fragment(self):
        _fragment, out = select_math_functions(MATH, "Math")
        reason = next(o["reason"] for o in out if o["function"] == "quoteVia")
        assert "external call" in reason

    def test_a_non_numeric_parameter_is_reported(self):
        _fragment, out = select_math_functions(MATH, "Math")
        reason = next(o["reason"] for o in out if o["function"] == "pay")
        assert "address" in reason

    def test_an_internal_function_is_not_callable_by_the_harness(self):
        _fragment, out = select_math_functions(MATH, "Math")
        reason = next(o["reason"] for o in out if o["function"] == "_hidden")
        assert "externally callable" in reason

    def test_a_multi_return_function_is_out_of_fragment(self):
        _fragment, out = select_math_functions(MATH, "Math")
        reason = next(o["reason"] for o in out if o["function"] == "pair")
        assert "several values" in reason

    def test_nothing_is_silently_dropped(self):
        fragment, out = select_math_functions(MATH, "Math")
        named = {f.name for f in fragment} | {o["function"] for o in out}
        assert named == {
            "mulDiv", "previewRedeem", "bump", "pay", "quoteVia", "_hidden", "pair",
        }

    def test_the_target_is_the_most_math_heavy_contract(self):
        plain = "pragma solidity ^0.8.0;\ncontract Plain { uint256 public x; }\n"
        _path, contract, _text = select_target(
            [("src/Plain.sol", plain), ("src/Math.sol", MATH)])
        assert contract == "Math"


class TestScaffold:
    def test_the_suite_logs_a_tagged_vector_line(self):
        fragment, _out = select_math_functions(MATH, "Math")
        suite = generate_vector_suite("Math", "src/Math.sol", fragment)
        assert "REFDIFF|mulDiv" in suite
        assert "console.log" in suite
        # Not vm.writeLine: that needs an fs_permissions entry in the target's
        # own foundry.toml, which this generator must not edit.
        assert "vm.writeLine" not in suite

    def test_a_constructor_less_target_gets_a_default_deployment(self):
        fragment, _out = select_math_functions(MATH, "Math")
        suite = generate_vector_suite("Math", "src/Math.sol", fragment)
        assert "return new Math();" in suite
        assert not suite.lstrip().startswith("abstract")

    def test_a_target_with_constructor_args_stays_abstract(self):
        fragment, _out = select_math_functions(MATH, "Math")
        suite = generate_vector_suite(
            "Math", "src/Math.sol", fragment, deployable=False)
        assert "abstract contract ReferenceDifferentialTest" in suite

    def test_the_reference_stub_refuses_rather_than_returning_a_wrong_answer(self):
        fragment, _out = select_math_functions(MATH, "Math")
        stub = generate_reference_stub(fragment)
        assert "raise NotImplementedError('mulDiv')" in stub
        assert "def mulDiv(a0: int, a1: int, a2: int) -> int:" in stub

    def test_the_reference_stub_is_valid_python(self):
        # It is emitted for a human to edit, so a syntax error in the scaffold
        # costs the whole lane.
        import ast

        fragment, _out = select_math_functions(MATH, "Math")
        ast.parse(generate_reference_stub(fragment))

    def test_the_stub_driver_round_trips_the_vector_format(self, tmp_path):
        import ast

        fragment, _out = select_math_functions(MATH, "Math")
        module = tmp_path / "ref.py"
        module.write_text(
            generate_reference_stub(fragment).replace(
                "raise NotImplementedError('mulDiv')", "return a0 * a1 // a2"))
        ast.parse(module.read_text())
        vectors = tmp_path / "v.txt"
        vectors.write_text("REFDIFF|mulDiv|10|3|4|=|7\n")
        ns: dict = {}
        exec(compile(module.read_text(), str(module), "exec"), ns)  # noqa: S102
        import contextlib
        import io

        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            ns["main"](str(vectors))
        assert parse_reference(json.loads(buf.getvalue())) == [
            Observation("mulDiv", (10, 3, 4), 7)
        ]


class TestVectors:
    def test_a_tagged_line_is_parsed(self):
        obs = parse_vectors("REFDIFF|mulDiv|10|3|4|=|7\nnoise\n")
        assert obs == [Observation("mulDiv", (10, 3, 4), 7)]

    def test_a_malformed_line_is_skipped(self):
        assert parse_vectors("REFDIFF|mulDiv|x|=|7") == []

    def test_duplicate_observations_collapse(self):
        text = "REFDIFF|f|1|=|2\nREFDIFF|f|1|=|2\n"
        assert len(parse_vectors(text)) == 1

    def test_reference_results_are_parsed(self):
        data = {"results": [{"function": "f", "args": [1], "value": 2}]}
        assert parse_reference(data) == [Observation("f", (1,), 2)]

    def test_a_malformed_reference_entry_is_skipped(self):
        data = {"results": [{"function": "f", "args": "nope", "value": 2}]}
        assert parse_reference(data) == []


class TestDiff:
    def test_a_rounding_divergence_reports_the_input_and_the_favoured_side(self):
        onchain = [Observation("previewRedeem", (7,), 3)]
        reference = [Observation("previewRedeem", (7,), 2)]
        [div] = diff_vectors(onchain, reference)
        assert div.args == [7]
        assert div.onchain == 3
        assert div.reference == 2
        assert div.direction == "ceil"
        # previewRedeem credits the caller; rounding up credits them dust.
        assert div.credits == "caller"
        assert div.favoursCaller is True
        assert "dust" in div.note

    def test_a_protocol_income_rounded_down_favours_the_caller(self):
        onchain = [Observation("previewMint", (7,), 2)]
        reference = [Observation("previewMint", (7,), 3)]
        [div] = diff_vectors(onchain, reference)
        assert div.direction == "floor"
        assert div.credits == "protocol"
        assert div.favoursCaller is True

    def test_an_equivalent_pair_reports_no_divergence(self):
        obs = [Observation("mulDiv", (10, 3, 4), 7)]
        assert diff_vectors(obs, list(obs)) == []

    def test_an_input_the_reference_never_saw_is_not_a_divergence(self):
        onchain = [Observation("mulDiv", (1, 2, 3), 0)]
        assert diff_vectors(onchain, []) == []

    def test_the_diverging_input_is_a_poc_seed(self):
        onchain = [Observation("previewRedeem", (7,), 3)]
        reference = [Observation("previewRedeem", (7,), 2)]
        [div] = diff_vectors(onchain, reference)
        assert "previewRedeem(7)" in div.pocSeed
        assert "3" in div.pocSeed and "2" in div.pocSeed

    def test_caller_favourable_divergences_rank_first(self):
        onchain = [Observation("previewRedeem", (1,), 3), Observation("f", (1,), 3)]
        reference = [Observation("previewRedeem", (1,), 2), Observation("f", (1,), 2)]
        divs = diff_vectors(onchain, reference)
        assert divs[0].function == "previewRedeem"


class TestShell:
    def test_a_target_without_a_math_fragment_is_not_applicable(self, tmp_path):
        plain = "pragma solidity ^0.8.0;\ncontract Plain { uint256 public x; }\n"
        result = run_reference_differential(
            tmp_path, [("src/Plain.sol", plain)], execute=False)
        assert result.status == "no-target"
        assert "not applicable" in result.notes

    def test_an_unauthored_reference_is_scaffolded_not_clean(self, tmp_path):
        result = run_reference_differential(
            tmp_path, [("src/Math.sol", MATH)], execute=False)
        assert result.status == "scaffolded"
        assert "compared NOTHING" in result.notes
        assert result.divergences == []
        assert (tmp_path / "test" / "audit-core" / SUITE_NAME).is_file()
        assert (tmp_path / "test" / "audit-core" / REFERENCE_NAME).is_file()

    def test_out_of_fragment_travels_into_the_artefact(self, tmp_path):
        result = run_reference_differential(
            tmp_path, [("src/Math.sol", MATH)], execute=False)
        assert {o["function"] for o in result.outOfFragment} >= {"bump", "quoteVia"}

    def test_a_previously_captured_vector_file_is_diffed_on_a_re_run(self, tmp_path):
        out = tmp_path / "audit-output" / "p5_dynamic_analysis"
        out.mkdir(parents=True)
        (out / "reference-vectors.txt").write_text("REFDIFF|previewRedeem|7|=|3\n")
        (out / RESULTS_NAME).write_text(json.dumps(
            {"results": [{"function": "previewRedeem", "args": [7], "value": 2}]}))
        result = run_reference_differential(
            tmp_path, [("src/Math.sol", MATH)], execute=False, output_dir=out)
        assert result.status == "run"
        assert len(result.divergences) == 1
        assert result.pocSeeds

    def test_agreement_bounds_its_own_claim(self, tmp_path):
        out = tmp_path / "audit-output" / "p5_dynamic_analysis"
        out.mkdir(parents=True)
        (out / "reference-vectors.txt").write_text("REFDIFF|previewRedeem|7|=|3\n")
        (out / RESULTS_NAME).write_text(json.dumps(
            {"results": [{"function": "previewRedeem", "args": [7], "value": 3}]}))
        result = run_reference_differential(
            tmp_path, [("src/Math.sol", MATH)], execute=False, output_dir=out)
        assert result.status == "run"
        assert result.divergences == []
        assert "those inputs" in result.notes

    def test_a_pre_0_8_target_does_not_get_an_uncompilable_suite(self, tmp_path):
        legacy = MATH.replace("^0.8.0", "^0.6.12")
        result = run_reference_differential(
            tmp_path, [("src/Math.sol", legacy)], execute=False)
        assert result.status == "scaffolded"
        assert "predates 0.8" in result.skippedReason
        assert not (tmp_path / "test" / "audit-core" / SUITE_NAME).is_file()
        # The Python half is version-independent and still worth emitting.
        assert (tmp_path / "test" / "audit-core" / REFERENCE_NAME).is_file()
