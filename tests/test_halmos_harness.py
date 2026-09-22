"""Tests for the Halmos symbolic-execution harness (#674)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p5_dynamic_analysis import halmos_harness as hh
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
)

VAULT = """
pragma solidity ^0.8.13;
contract Vault {
    function deposit(uint256 assets, address receiver) public returns (uint256) {}
    function withdraw(uint256 assets) external returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
}
"""

# Real halmos ordering: the `Counterexample:` block is printed by the solver
# callback *while the test runs*, i.e. immediately BEFORE that test's `[FAIL]`
# summary line — verified against halmos/__main__.py (`future_callback` prints
# the model; the `[PASS]/[FAIL]` line is printed after the run loop). (#2309)
FAIL_OUTPUT = """
Running 2 tests for test/audit-core/HalmosChecks.t.sol:HalmosChecks
[PASS] check_supply() (paths: 3, time: 0.5s)
Counterexample:
    p_deposit_p0_uint256 = 0x0000000000000000000000000000000000000000000000000000000000000001
[FAIL] check_solvency() (paths: 4, time: 0.8s)
Symbolic test result: 1 passed; 1 failed
"""

INCONCLUSIVE_OUTPUT = """
[PASS] check_supply() (paths: 3, time: 0.5s)
[TIMEOUT] check_solvency() (paths: 4, time: 1800s)
[ERROR] check_lending() (paths: 0, time: 0.1s)
"""

PASS_OUTPUT = """
[PASS] check_solvency() (paths: 3, time: 0.5s)
Symbolic test result: 1 passed; 0 failed
"""


def _repo(tmp_path: Path, *, cheatcodes: bool = True) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    if cheatcodes:
        # The generated harness imports halmos-cheatcodes/SymTest.sol. Without
        # the dependency the harness is parked outside the compiled test path so
        # it cannot break `forge build` repo-wide, so a test that expects the
        # real .t.sol must provide it. (#2268)
        (repo / "lib" / "halmos-cheatcodes").mkdir(parents=True)
    return repo


def _with_invariants(out: Path) -> None:
    d = out / "p2_threat_modeling"
    d.mkdir(parents=True)
    (d / "invariants.json").write_text(json.dumps({
        "accounting": [{"id": "solvency",
                        "expression": "target.totalAssets() >= 0",
                        "description": "assets non-negative"}],
        "authorization": [], "lifecycle": [], "economic": [],
    }))


# ── generation ─────────────────────────────────────────────────────────


class TestGenerate:
    def test_emits_check_functions_and_symbolic_inputs(self):
        invs = [Invariant("solvency", "target.totalAssets() >= 0", "solvent")]
        eps = [
            EntryPoint("deposit", ("uint256", "address"), "nonpayable"),
            EntryPoint("totalAssets", (), "view"),
        ]
        src = hh.generate_halmos_tests(invs, eps, "Vault", "src/Vault.sol")
        assert "contract HalmosChecks is SymTest, Test" in src
        assert "function check_solvency() public" in src
        assert 'assertTrue(target.totalAssets() >= 0, "solvency");' in src
        # deposit is driven symbolically; the view function is not.
        assert 'svm.createUint256("deposit_p0")' in src
        assert 'svm.createAddress("deposit_p1")' in src
        # the view function totalAssets is not driven as a symbolic action.
        actions = src.split("_symbolicActions")[1].split("check_")[0]
        assert "target.deposit(" in actions
        assert "target.totalAssets(" not in actions

    def test_odd_width_bytesn_uses_truncated_bytes32(self):
        # Only createBytes4/createBytes32 are real SymTest cheatcodes; other
        # widths must derive from a symbolic bytes32 via a narrowing cast, or
        # the harness won't compile. (#1137)
        assert hh._symbolic_arg("bytes4", "l") == 'svm.createBytes4("l")'
        assert hh._symbolic_arg("bytes32", "l") == 'svm.createBytes32("l")'
        assert hh._symbolic_arg("bytes8", "l") == 'bytes8(svm.createBytes32("l"))'
        assert hh._symbolic_arg("bytes16", "l") == 'bytes16(svm.createBytes32("l"))'

    def test_bytesn_harness_emits_no_invalid_cheatcode(self):
        eps = [EntryPoint("f", ("bytes8", "bytes16"), "nonpayable")]
        src = hh.generate_halmos_tests([], eps, "V", "src/V.sol")
        assert "createBytes8" not in src and "createBytes16" not in src
        assert 'bytes8(svm.createBytes32("f_p0"))' in src
        assert 'bytes16(svm.createBytes32("f_p1"))' in src

    def test_seeded_address_this_holder_is_non_vacuous(self):
        # A seeded ERC20 supply bound written against address(this) is vacuous
        # in the symbolic harness: address(this) is the never-funded HalmosChecks
        # contract, so target.balanceOf(address(this)) <= totalSupply() is just
        # 0 <= supply, an unconditional PASS → false provenProperty (#1135). The
        # holder must be rebound to a Halmos symbolic address so the assertion
        # quantifies over every holder rather than a constant-true placeholder.
        invs = [Invariant(
            "erc20_balance_within_supply",
            "target.balanceOf(address(this)) <= target.totalSupply()",
            "no single balance exceeds total supply")]
        src = hh.generate_halmos_tests(invs, [], "Token", "src/Token.sol")
        check = src.split("check_erc20_balance_within_supply")[1]
        # the vacuous never-funded holder is gone from the assertion
        assert "balanceOf(address(this))" not in check
        # a symbolic holder is declared and used in the (still real) bound
        assert 'address _holder_erc20_balance_within_supply = ' \
               'svm.createAddress("_holder_erc20_balance_within_supply");' in src
        assert (
            'assertTrue(target.balanceOf(_holder_erc20_balance_within_supply) '
            '<= target.totalSupply(), "erc20_balance_within_supply");') in src

    def test_expression_without_address_this_is_unchanged(self):
        invs = [Invariant("solvency", "target.totalAssets() >= 0", "solvent")]
        src = hh.generate_halmos_tests(invs, [], "Vault", "src/Vault.sol")
        assert 'assertTrue(target.totalAssets() >= 0, "solvency");' in src
        assert "createAddress" not in src

    def test_expressionless_invariant_becomes_todo_stub(self):
        # An empty body named check_* was matched by `halmos --function check_`,
        # reported [PASS], and recorded in provenProperties — a prose invariant
        # read downstream as symbolically proven. The stub keeps its TODO but
        # sits outside the check_ selection. (#2264)
        invs = [Invariant("mystery", "", "hard to encode")]
        src = hh.generate_halmos_tests(invs, [], "Vault", "src/Vault.sol")
        assert "function todo_mystery() public" in src
        assert "function check_mystery() public" not in src
        assert "// TODO: encode invariant: hard to encode" in src

    def test_manifest_splits_encoded_from_prose_invariants(self, tmp_path):
        # The split must reach the manifest too, so a consumer can tell a real
        # symbolic property from a stub the run never sees. (#2264)
        repo = tmp_path / "repo"
        (repo / "lib" / "halmos-cheatcodes").mkdir(parents=True)
        manifest = hh.write_halmos_harness(
            repo, "Vault", "src/Vault.sol", [],
            [Invariant("real", "target.a() >= 0", ""), Invariant("prose", "", "x")])
        assert manifest["machineChecked"] == ["real"]
        assert manifest["descriptiveOnly"] == ["prose"]

    def test_signed_int_params_are_symbolic(self):
        # int/intN had no branch and fell through to `_default_value`, so a
        # signed parameter was explored only at the literal 0 while the result
        # was still recorded as a proof over all inputs. (#2310)
        assert hh._symbolic_arg("int256", "l") == 'svm.createInt256("l")'
        assert hh._symbolic_arg("int128", "l") == 'svm.createInt(128, "l")'
        assert hh._symbolic_arg("int", "l") == 'svm.createInt256("l")'
        eps = [EntryPoint("rebalance", ("int256",), "nonpayable")]
        src = hh.generate_halmos_tests([], eps, "V", "src/V.sol")
        assert 'target.rebalance(svm.createInt256("rebalance_p0"))' in src

    def test_struct_param_binds_a_zeroinit_local_not_a_cast(self):
        # `_symbolic_arg` delegated a struct to `_default_value`, whose own
        # docstring says structs never reach it — emitting `Order(address(0))`:
        # wrong arity for a multi-member struct and an unqualified nested name.
        # (#2267)
        src_text = """\
contract Book {
    struct Order { address maker; uint256 price; }
    function submit(Order calldata o, uint256 p) external {}
}
"""
        eps = [EntryPoint("submit", ("Order", "uint256"), "nonpayable",
                          (), (0,), (), ())]
        src = hh.generate_halmos_tests(
            [], eps, "Book", "src/Book.sol", source_text=src_text)
        assert "Book.Order memory _submit_p0;" in src
        assert "target.submit(_submit_p0, " in src
        assert "Order(address(0))" not in src

    def test_out_of_scope_struct_param_is_not_driven(self):
        # Mirrors the fuzz handler's #1963 filter: the harness imports only the
        # target's file, so a struct from elsewhere cannot be declared. (#2269)
        eps = [
            EntryPoint("handleOps", ("UserOperation",), "nonpayable",
                       (), (0,), (), (), (0,)),
            EntryPoint("deposit", ("uint256",), "nonpayable"),
        ]
        src = hh.generate_halmos_tests([], eps, "EP", "src/EP.sol")
        assert "target.handleOps(" not in src
        assert "target.deposit(" in src

    def test_global_import_accompanies_the_named_one(self):
        # The deploy line and the driven calls reference other file-level types
        # from the target's source; a named-only import leaves them undeclared
        # and HalmosChecks.t.sol never compiles. (#2265)
        src = hh.generate_halmos_tests([], [], "Vault", "src/Vault.sol")
        assert 'import {Vault} from "src/Vault.sol";' in src
        assert 'import "src/Vault.sol";' in src

    def test_duplicate_ids_are_disambiguated(self):
        invs = [
            Invariant("dup", "a == b", ""),
            Invariant("dup", "c == d", ""),
        ]
        src = hh.generate_halmos_tests(invs, [], "Vault", "src/Vault.sol")
        assert "function check_dup()" in src
        assert "function check_dup_2()" in src

    def test_invariant_id_is_escaped_in_assert_label(self):
        # A quote in the invariant id must not break out of the Solidity string
        # literal in the assertTrue label — an unescaped id yields an
        # uncompilable harness → zero symbolic results (#1819).
        invs = [Invariant('weird"id', "target.a() >= 0", "")]
        src = hh.generate_halmos_tests(invs, [], "Vault", "src/Vault.sol")
        assert 'assertTrue(target.a() >= 0, "weird\\"id");' in src
        # the raw, label-opening form does not appear
        assert '"weird"id"' not in src

    def test_sol_str_literal_escapes_specials(self):
        assert hh._sol_str_literal("plain") == "plain"
        assert hh._sol_str_literal('a"b') == 'a\\"b'
        assert hh._sol_str_literal("a\\b") == "a\\\\b"
        assert hh._sol_str_literal("a\nb\tc\rd") == "a\\nb\\tc\\rd"

    def test_constructor_args_emit_setup_valid_deploy(self):
        # (#1819 b) A constructor with params cannot deploy as bare `new C()`
        # (`Wrong argument count`). The halmos setUp must pass setUp-valid
        # type-default args — an `address` becomes `address(this)`, NOT the
        # handler-scoped `actor` local — so the symbolic harness compiles.
        eps = [EntryPoint("go", (), "nonpayable")]
        src = hh.generate_halmos_tests(
            [], eps, "Vault", "src/Vault.sol",
            constructor_params=("address", "uint256"))
        assert "target = new Vault(address(this), 0);" in src
        assert "new Vault()" not in src
        assert "new Vault(actor" not in src
        # a no-arg constructor is unchanged (backward compatible default).
        assert "target = new Vault();" in hh.generate_halmos_tests(
            [], eps, "Vault", "src/Vault.sol")

    def test_enum_param_drives_integer_default_not_address(self):
        # (#1819 c) An enum param has no Halmos symbolic constructor and falls
        # back to `_default_value`. Without enum context that yields the
        # uncompilable `Vote(address(0))`; the driver must thread the enum type
        # set so it emits the integer cast `Vote(0)` instead.
        eps = [EntryPoint("cast", ("Vote",), "nonpayable", (), (), (0,), ())]
        src = hh.generate_halmos_tests([], eps, "Gov", "src/Gov.sol")
        assert "target.cast(Vote(0))" in src
        assert "Vote(address(0))" not in src

    def test_udvt_param_drives_wrap_default_not_address(self):
        # (#1819 c) A user-defined value-type param likewise falls back to
        # `_default_value`; its zero value is `Price.wrap(0)`, never the
        # contract-style `Price(address(0))`.
        eps = [EntryPoint("setPrice", ("Price",), "nonpayable", (), (), (), (0,))]
        src = hh.generate_halmos_tests([], eps, "P", "src/P.sol")
        assert "target.setPrice(Price.wrap(0))" in src
        assert "Price(address(0))" not in src

    def test_symbolic_arg_threads_enum_and_udvt_context(self):
        # Unit check: `_symbolic_arg` forwards enum/udvt context to
        # `_default_value` for types Halmos cannot make symbolic. (#1819)
        assert hh._symbolic_arg("Vote", "l", enums={"Vote"}) == "Vote(0)"
        assert hh._symbolic_arg("Price", "l", udvts={"Price"}) == "Price.wrap(0)"
        # no context -> bare contract cast (unchanged legacy behaviour).
        assert hh._symbolic_arg("Vote", "l") == "Vote(address(0))"


# ── parse ──────────────────────────────────────────────────────────────


class TestParse:
    def test_parses_proven_and_violation(self):
        parsed = hh.parse_halmos_output(FAIL_OUTPUT)
        assert parsed["proven"] == ["check_supply"]
        assert parsed["violations"][0]["name"] == "check_solvency"
        assert "p_deposit_p0_uint256" in parsed["violations"][0]["counterexample"]

    def test_clean_output_has_no_violations(self):
        parsed = hh.parse_halmos_output(PASS_OUTPUT)
        assert parsed["proven"] == ["check_solvency"]
        assert parsed["violations"] == []

    def test_timeout_and_error_are_inconclusive_not_violations(self):
        # `[TIMEOUT]`/`[ERROR]` mean the property was not *decided*. Ingesting
        # them as violations manufactured a high-severity finding with an empty
        # counterexample that flowed into p6/p7. (#2266)
        parsed = hh.parse_halmos_output(INCONCLUSIVE_OUTPUT)
        assert parsed["proven"] == ["check_supply"]
        assert parsed["violations"] == []
        assert parsed["inconclusive"] == [
            {"name": "check_solvency", "verdict": "timeout"},
            {"name": "check_lending", "verdict": "error"},
        ]

    def test_counterexample_belongs_to_the_verdict_below_it(self):
        # halmos prints the model *before* the verdict line it belongs to, so a
        # forward scan stamped each violation with the NEXT property's model and
        # left the last one empty — the p6 PoC author then built against the
        # wrong witness. (#2309)
        out = """\
Counterexample:
    p_shares_uint256 = 0x02
[FAIL] check_noInflation() (paths: 2, time: 0.3s)
Counterexample:
    p_assets_uint256 = 0x07
[FAIL] check_solvency() (paths: 2, time: 0.4s)
"""
        parsed = hh.parse_halmos_output(out)
        by_name = {v["name"]: v["counterexample"] for v in parsed["violations"]}
        assert by_name["check_noInflation"] == "p_shares_uint256 = 0x02"
        assert by_name["check_solvency"] == "p_assets_uint256 = 0x07"

    def test_verdict_without_its_own_model_gets_no_counterexample(self):
        # The backward scan stops at the preceding verdict, so a violation never
        # steals an earlier test's model. (#2309)
        out = """\
Counterexample:
    p_a_uint256 = 0x01
[FAIL] check_first() (paths: 1, time: 0.1s)
[FAIL] check_second() (paths: 1, time: 0.1s)
"""
        parsed = hh.parse_halmos_output(out)
        by_name = {v["name"]: v["counterexample"] for v in parsed["violations"]}
        assert by_name["check_first"] == "p_a_uint256 = 0x01"
        assert by_name["check_second"] == ""


# ── run integration ────────────────────────────────────────────────────


class TestRun:
    def test_generate_only_writes_harness_but_does_not_run(self, tmp_path):
        repo = _repo(tmp_path)
        res = hh.run_halmos(repo, generate_only=True)
        assert res["available"] is False and res["ran"] is False
        assert res["skippedReason"] == "prepared only; execution not requested"
        assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()

    def test_graceful_without_halmos(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)
        monkeypatch.setattr(hh.shutil, "which", lambda name: None)
        res = hh.run_halmos(repo)
        assert res["available"] is False and res["ran"] is False
        assert "not found" in res["skippedReason"]
        assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()

    def test_counterexample_becomes_violation(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 1
            stdout = FAIL_OUTPUT
            stderr = ""

        monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
        monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
        res = hh.run_halmos(repo)
        assert res["available"] is True and res["ran"] is True and res["ok"] is False
        assert res["violations"][0]["property"] == "check_solvency"
        assert res["violations"][0]["tool"] == "halmos"
        assert res["violations"][0]["method"] == "symbolic"
        assert res["provenProperties"][0]["property"] == "check_supply"

    def test_proved_becomes_proven_property(self, tmp_path, monkeypatch):
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = PASS_OUTPUT
            stderr = ""

        monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
        monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
        res = hh.run_halmos(repo)
        assert res["ok"] is True and res["violations"] == []
        assert res["provenProperties"][0]["property"] == "check_solvency"
        assert res["provenProperties"][0]["tool"] == "halmos"
        assert res["testRuns"][0]["result"] == "pass"

    def test_zero_exit_without_verdict_is_not_ok(self, tmp_path, monkeypatch):
        # A halmos run that exits 0 with unparseable/empty output proves
        # nothing; it must not read as a clean run (ok:true) just because the
        # process returned 0 and named no violations. (#1819)
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = "halmos 0.1.0\nNothing to run.\n"
            stderr = ""

        monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
        monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
        res = hh.run_halmos(repo)
        assert res["ran"] is True
        assert res["ok"] is False
        assert res["provenProperties"] == [] and res["violations"] == []
        assert "no parseable" in res["skippedReason"]

    def test_undecided_run_is_not_ok_and_records_no_violation(
            self, tmp_path, monkeypatch):
        # A solver timeout is not a violation and not a proof. (#2266)
        repo = _repo(tmp_path)

        class _Proc:
            returncode = 0
            stdout = INCONCLUSIVE_OUTPUT
            stderr = ""

        monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
        monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
        res = hh.run_halmos(repo)
        assert res["ran"] is True
        assert res["violations"] == []
        assert res["ok"] is False
        assert [u["property"] for u in res["inconclusiveProperties"]] == [
            "check_solvency", "check_lending"]
        assert "undecided" in res["skippedReason"]
        results = {r["property"]: r["result"] for r in res["testRuns"]}
        assert results["check_solvency"] == "inconclusive"
        assert results["check_supply"] == "pass"

    def test_harness_is_parked_when_cheatcodes_are_missing(self, tmp_path):
        # HalmosChecks.t.sol imports halmos-cheatcodes/SymTest.sol, which
        # audit-core never installs. Dropped into the compiled Foundry test path
        # it fails `forge build` for the entire repository — taking out the
        # Foundry invariant campaign in the same phase and the target's own
        # suite. (#2268)
        repo = _repo(tmp_path, cheatcodes=False)
        res = hh.run_halmos(repo)
        assert not (repo / "test" / "audit-core" / "HalmosChecks.t.sol").exists()
        parked = repo / "test" / "audit-core" / "HalmosChecks.t.sol.disabled"
        assert parked.is_file()
        assert "halmos-cheatcodes" in res["skippedReason"]
        assert "forge install" in res["skippedReason"]
        assert res["ran"] is False and res["ok"] is False

    def test_stale_breaking_harness_is_removed_when_cheatcodes_vanish(self, tmp_path):
        # A .t.sol left by an earlier run (when the lib was present) keeps
        # breaking the build; parking must clean it up. (#2268)
        repo = _repo(tmp_path, cheatcodes=False)
        live = repo / "test" / "audit-core" / "HalmosChecks.t.sol"
        live.parent.mkdir(parents=True, exist_ok=True)
        live.write_text("// stale\n")
        hh.run_halmos(repo, generate_only=True)
        assert not live.exists()

    def test_remapping_alone_counts_as_resolvable(self, tmp_path):
        repo = _repo(tmp_path, cheatcodes=False)
        (repo / "remappings.txt").write_text(
            "halmos-cheatcodes/=lib/halmos-cheatcodes/src/\n")
        hh.run_halmos(repo, generate_only=True)
        assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()

    def test_sibling_interface_methods_are_not_driven(self, tmp_path):
        # Unscoped extraction attributed a sibling interface's functions to the
        # deploy target, so the harness emitted `target.pokeOracle(...)` —
        # `Member not found`, uncompilable harness, zero symbolic results while
        # the tool still reported a written scaffold. (#2269)
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "lib" / "halmos-cheatcodes").mkdir(parents=True)
        (repo / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.13;\n"
            "interface IOracle { function pokeOracle(uint256 p) external; }\n"
            "contract Vault { function deposit(uint256 a) external {} }\n")
        hh.run_halmos(repo, generate_only=True)
        harness = (repo / "test" / "audit-core" / "HalmosChecks.t.sol").read_text()
        assert "target.deposit(" in harness
        assert "pokeOracle" not in harness

    def test_raw_halmos_output_is_saved(self, tmp_path, monkeypatch):
        # The skippedReason tells the auditor to "inspect the halmos output",
        # which was impossible: the only copy was discarded after parsing. (#2340)
        repo = _repo(tmp_path)
        out = tmp_path / "out"

        class _Proc:
            returncode = 0
            stdout = "halmos 0.2.0\nNothing to run.\n"
            stderr = ""

        monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
        monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
        res = hh.run_halmos(repo, output_dir=out)
        raw = out / "raw" / "halmos.txt"
        assert raw.is_file()
        assert "Nothing to run." in raw.read_text()
        assert str(raw) in res["skippedReason"]

    def test_no_target_degrades(self, tmp_path):
        repo = tmp_path / "empty"
        repo.mkdir()
        res = hh.run_halmos(repo)
        assert res["skippedReason"] == "no suitable target contract found"

    def test_run_threads_constructor_args_into_harness(self, tmp_path):
        # End-to-end: `run_halmos` must detect the target's constructor params and
        # deploy `new Vault(address(this))`, not the invalid bare `new Vault()`,
        # so the written harness compiles for a constructor-arg target. (#1819)
        repo = tmp_path / "repo"
        (repo / "src").mkdir(parents=True)
        (repo / "lib" / "halmos-cheatcodes").mkdir(parents=True)
        (repo / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.13;\n"
            "contract Vault {\n"
            "    constructor(address admin) {}\n"
            "    function deposit(uint256 assets) external returns (uint256) {}\n"
            "}\n")
        hh.run_halmos(repo, generate_only=True)
        harness = (repo / "test" / "audit-core" / "HalmosChecks.t.sol").read_text()
        assert "target = new Vault(address(this));" in harness
        assert "new Vault()" not in harness


# ── CLI end-to-end ─────────────────────────────────────────────────────


def test_cli_folds_violation_into_test_results(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 1
        stdout = FAIL_OUTPUT
        stderr = ""

    monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
    monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "halmos-check", str(repo), "--output-dir", str(out)],
    )
    main()
    assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()
    tr = json.loads((out / "p5_dynamic_analysis" / "test-results.json").read_text())
    assert any(v["property"] == "check_solvency" for v in tr["violations"])
    assert any(p["property"] == "check_supply" for p in tr["provenProperties"])


def test_cli_skip_tools_does_not_write_harness(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "halmos-check", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    assert not (repo / "test" / "audit-core" / "HalmosChecks.t.sol").exists()


def test_mcp_tool_folds_results(tmp_path, monkeypatch):
    from audit_core.mcp_server import halmos_check

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)

    class _Proc:
        returncode = 0
        stdout = PASS_OUTPUT
        stderr = ""

    monkeypatch.setattr(hh.shutil, "which", lambda name: "/usr/bin/halmos")
    monkeypatch.setattr(hh, "run", lambda *a, **k: _Proc())
    tr = asyncio.run(halmos_check(str(repo), str(out)))
    assert any(p["property"] == "check_solvency" for p in tr["provenProperties"])
    assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()


class TestTheHarnessNeverBreaksTheBuild:
    """`_halmos_cheatcodes_available` is a proxy; the compiler is the authority.

    It greps remappings.txt / foundry.toml for the name, so it says "resolvable"
    for a repo where the import still does not compile. When it is wrong the
    harness lands as a live `.t.sol` and breaks `forge build` for the WHOLE
    repository — taking out the Foundry invariant campaign in the same phase and
    the target's own suite. That happened on sushi-trident: a previously parked
    harness was un-parked and the build went red. (#3312)
    """

    def _repo(self, tmp_path: Path) -> Path:
        (tmp_path / "foundry.toml").write_text(
            '[profile.default]\nremappings = ["halmos-cheatcodes/=lib/x/"]\n')
        return tmp_path

    def _write(self, repo: Path) -> dict:
        return hh.write_halmos_harness(
            repo, contract="Vault", import_path="../../src/Vault.sol",
            entry_points=[], invariants=[])

    def test_an_uncompilable_harness_is_parked_not_left_live(
        self, tmp_path, monkeypatch,
    ) -> None:
        repo = self._repo(tmp_path)
        monkeypatch.setattr(
            hh, "verify_build", lambda r: (False, "Error (6275): not found"),
            raising=False)
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as isuite
        monkeypatch.setattr(
            isuite, "verify_build", lambda r: (False, "Error (6275): not found"))

        manifest = self._write(repo)
        assert manifest["status"] == "parked"
        live = Path(manifest["scaffoldPath"]).name
        assert live.endswith(".disabled")

    def test_the_reason_names_the_compiler_error(self, tmp_path, monkeypatch) -> None:
        repo = self._repo(tmp_path)
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as isuite
        monkeypatch.setattr(
            isuite, "verify_build", lambda r: (False, "Error (6275): not found"))

        manifest = self._write(repo)
        assert "Error (6275)" in manifest["blockedReason"]
        assert "does not compile" in manifest["blockedReason"]

    def test_no_live_t_sol_is_left_behind(self, tmp_path, monkeypatch) -> None:
        """The live file must be removed, not merely shadowed by the parked one."""
        repo = self._repo(tmp_path)
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as isuite
        monkeypatch.setattr(isuite, "verify_build", lambda r: (False, "boom"))

        self._write(repo)
        from audit_core.runner import audit_core_test_dir
        live = audit_core_test_dir(repo) / "HalmosChecks.t.sol"
        assert not live.exists()

    def test_a_compiling_harness_stays_live(self, tmp_path, monkeypatch) -> None:
        repo = self._repo(tmp_path)
        import audit_core.phases.p5_dynamic_analysis.invariant_suite as isuite
        monkeypatch.setattr(isuite, "verify_build", lambda r: (True, ""))

        manifest = self._write(repo)
        assert manifest["status"] == "generated"
        assert not manifest["scaffoldPath"].endswith(".disabled")


class TestTheHarnessRefusesATargetItCannotApplyTo:
    """A pre-0.8 target cannot host this harness at ANY pragma. (#3729)

    Same bug class as #3697 / #3712 / #3728 — a generator writing into the
    target's own test tree without checking what that tree can compile — but the
    right fix here is the opposite of its siblings. They templatize the pragma
    and fall back to `harness_shim`'s pre-0.8 stand-in. This harness cannot:
    halmos-cheatcodes' `SymTest` and halmos itself both require >=0.8, so the
    hardcoded `^0.8.13` is CORRECT and there is nothing to templatize. What was
    missing is that the harness must then be parked rather than written live.

    `_halmos_cheatcodes_available` was carrying the whole decision, and it only
    answers "is the library reachable". With a halmos-cheatcodes remapping on a
    ^0.6.0 target it answered yes, and a live ^0.8.13 `.t.sol` landed in a 0.6
    test tree. `verify_build` does not catch it: it returns success whenever the
    target has no `foundry.toml`.
    """

    SRC_06 = "pragma solidity ^0.6.0;\ncontract Vault { function f() external {} }\n"
    SRC_08 = "pragma solidity ^0.8.0;\ncontract Vault { function f() external {} }\n"

    def _repo(self, tmp_path: Path, src: str, remap: str) -> Path:
        (tmp_path / "contracts").mkdir(parents=True, exist_ok=True)
        (tmp_path / "contracts" / "Vault.sol").write_text(src)
        (tmp_path / "remappings.txt").write_text(remap)
        return tmp_path

    def _write(self, repo: Path, src: str) -> dict:
        return hh.write_halmos_harness(
            repo, contract="Vault", import_path="../../contracts/Vault.sol",
            entry_points=[], invariants=[], source_text=src)

    def test_a_pre_08_target_is_parked_even_with_cheatcodes_resolvable(
        self, tmp_path,
    ) -> None:
        """The regression proper."""
        repo = self._repo(
            tmp_path, self.SRC_06, "halmos-cheatcodes/=lib/halmos-cheatcodes/src/\n")
        manifest = self._write(repo, self.SRC_06)
        assert manifest["status"] == "parked"
        assert not (repo / "test/audit-core/HalmosChecks.t.sol").exists()
        assert (repo / "test/audit-core/HalmosChecks.t.sol.disabled").is_file()

    def test_the_reason_says_halmos_does_not_apply_not_install_the_library(
        self, tmp_path,
    ) -> None:
        """On a pre-0.8 target "forge install halmos-cheatcodes" is advice that
        cannot work, and a reader following it learns nothing about why the lane
        is empty."""
        repo = self._repo(
            tmp_path, self.SRC_06, "halmos-cheatcodes/=lib/halmos-cheatcodes/src/\n")
        reason = self._write(repo, self.SRC_06)["blockedReason"]
        assert "predates 0.8" in reason
        assert "forge install" not in reason

    def test_a_modern_target_stays_live(self, tmp_path) -> None:
        """Positive control: the healthy path must still generate.

        Note this deliberately does NOT require forge-std to resolve. Whether
        the import resolves is the compiler's question, and
        `test_remapping_alone_counts_as_resolvable` pins the existing contract
        that a halmos-cheatcodes remapping alone is enough to go live. Gating
        that on a grep would silently disable the symbolic lane wherever the
        grep guesses wrong.
        """
        repo = self._repo(
            tmp_path, self.SRC_08, "halmos-cheatcodes/=lib/halmos-cheatcodes/src/\n")
        manifest = self._write(repo, self.SRC_08)
        assert manifest["status"] == "generated"
        assert (repo / "test/audit-core/HalmosChecks.t.sol").is_file()
