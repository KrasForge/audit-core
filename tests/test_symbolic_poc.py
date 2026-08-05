"""Directed symbolic PoC-input synthesis (p5→p6) (#2111)."""

from __future__ import annotations

from unittest.mock import patch

from audit_core.symbolic_poc import (
    FindingSink,
    SolvedInput,
    build_query_test,
    map_to_params,
    parse_halmos_counterexample,
    seed_poc,
    synthesize,
)


def _sink() -> FindingSink:
    return FindingSink(
        contract="Vault",
        function="withdraw",
        params=(("uint256", "amount"), ("address", "to")),
        bug_condition="target.totalAssets() < target.totalLiabilities()",
        setup=("vm.deal(address(target), 100 ether);",),
        import_path="src/Vault.sol",
    )


class TestBuildQueryTest:
    def test_symbolic_params_and_negated_assert(self):
        src = build_query_test(_sink())
        assert "function check_reach_withdraw(uint256 amount, address to) public" in src
        assert "target.withdraw(amount, to);" in src
        # The solver looks for a failing assertion => negate the bug condition.
        assert "assert(!(target.totalAssets() < target.totalLiabilities()));" in src

    def test_imports_and_setup(self):
        src = build_query_test(_sink())
        assert 'import {SymTest} from "halmos-cheatcodes/SymTest.sol";' in src
        assert 'import {Vault} from "src/Vault.sol";' in src
        assert "vm.deal(address(target), 100 ether);" in src

    def test_missing_import_path_leaves_comment(self):
        sink = FindingSink("T", "f", (("uint256", "x"),), "x == 0")
        assert '// import {T} from "<path>";' in build_query_test(sink)


class TestParseCounterexample:
    def test_parses_first_block(self):
        out = parse_halmos_counterexample(
            "[FAIL] check_reach_withdraw(uint256,address)\n"
            "Counterexample:\n"
            "    p_amount_uint256_00 = 0x0000000000000000000000000000000000000000000000000000000000000064\n"
            "    p_to_address_01 = 0x00000000000000000000000000000000deadbeef\n"
            "\n"
            "Symbolic test result: 0 passed; 1 failed\n"
        )
        assert out["p_amount_uint256_00"].endswith("64")
        assert "deadbeef" in out["p_to_address_01"]

    def test_no_counterexample(self):
        assert parse_halmos_counterexample("[PASS] check_x() (paths: 3)") == {}


class TestMapToParams:
    def test_maps_by_substring(self):
        raw = {"p_amount_uint256_00": "0x64", "p_to_address_01": "0xdead"}
        solved = map_to_params(raw, _sink())
        assert solved == {"amount": "0x64", "to": "0xdead"}

    def test_unpinned_param_absent(self):
        raw = {"p_amount_uint256_00": "0x64"}
        solved = map_to_params(raw, _sink())
        assert solved == {"amount": "0x64"}


class TestSeedPoc:
    def test_uses_solved_values(self):
        solved = SolvedInput("solved", {"amount": "0x64", "to": "0xdeadbeef"})
        poc = seed_poc(_sink(), solved)
        assert "target.withdraw(0x64, 0xdeadbeef);" in poc
        assert 'assertTrue(target.totalAssets() < target.totalLiabilities(), "bug condition reproduced");' in poc

    def test_unpinned_param_gets_default(self):
        solved = SolvedInput("solved", {"amount": "0x64"})
        poc = seed_poc(_sink(), solved)
        # `to` was not solved → address default.
        assert "target.withdraw(0x64, address(0));" in poc


class TestSynthesizeDegradation:
    def test_skip_tools(self):
        res = synthesize(_sink(), skip_tools=True)
        assert res.solved.status == "skipped"
        assert "skip-tools" in res.solved.skipped_reason
        assert res.query_test  # the test is still emitted

    def test_halmos_absent(self):
        # Asserted on the machine ("not installed in CI") rather than on the
        # behaviour, so it failed wherever halmos *is* installed. Make absence
        # the fixture instead.
        with patch("audit_core.symbolic_poc.which", return_value=None):
            res = synthesize(_sink())
        assert res.solved.status == "skipped"
        assert res.query_test.startswith("// SPDX")
        assert res.poc == ""

    def test_result_to_dict(self):
        res = synthesize(_sink(), skip_tools=True)
        d = res.to_dict()
        assert set(d) == {"queryTest", "solved", "poc"}
        assert d["solved"]["status"] == "skipped"
