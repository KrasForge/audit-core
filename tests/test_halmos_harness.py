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

FAIL_OUTPUT = """
Running 2 tests for test/audit-core/HalmosChecks.t.sol:HalmosChecks
[PASS] check_supply() (paths: 3, time: 0.5s)
[FAIL] check_solvency() (paths: 4, time: 0.8s)
Counterexample:
    p_deposit_p0_uint256 = 0x0000000000000000000000000000000000000000000000000000000000000001
Symbolic test result: 1 passed; 1 failed
"""

PASS_OUTPUT = """
[PASS] check_solvency() (paths: 3, time: 0.5s)
Symbolic test result: 1 passed; 0 failed
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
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
        invs = [Invariant("mystery", "", "hard to encode")]
        src = hh.generate_halmos_tests(invs, [], "Vault", "src/Vault.sol")
        assert "function check_mystery() public" in src
        assert "// TODO: encode invariant: hard to encode" in src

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


# ── run integration ────────────────────────────────────────────────────


class TestRun:
    def test_skip_tools_writes_harness_but_does_not_run(self, tmp_path):
        repo = _repo(tmp_path)
        res = hh.run_halmos(repo, skip_tools=True)
        assert res["available"] is False and res["ran"] is False
        assert res["skippedReason"] == "skipped (--skip-tools)"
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
        (repo / "src" / "Vault.sol").write_text(
            "pragma solidity ^0.8.13;\n"
            "contract Vault {\n"
            "    constructor(address admin) {}\n"
            "    function deposit(uint256 assets) external returns (uint256) {}\n"
            "}\n")
        hh.run_halmos(repo, skip_tools=True)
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


def test_cli_skip_tools_writes_harness(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    _with_invariants(out)
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "halmos-check", str(repo),
         "--output-dir", str(out), "--skip-tools"],
    )
    main()
    assert (repo / "test" / "audit-core" / "HalmosChecks.t.sol").is_file()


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
