"""Phase-5 regressions: results that read as checked when nothing was.

Each class pins one defect, reproduced from a concrete input:

* invariant kill-rate scored a mutant whose run timed out or did not compile
  as "survived" (a derivation gap), with ``degraded: false``;
* the metamorphic campaign read an untagged ``[FAIL: …]`` as "relation holds";
* the metamorphic harness passed vacuously when every call reverted, and
  emitted ``new Target()`` for a constructor that takes parameters;
* the mutation planner emitted syntax-error mutants on shift / step operators,
  and the campaign scored a non-compiling tree as a kill;
* ``parse_unattributed_failures`` missed forge's older ``[FAIL. Reason: …]``
  and bare ``[FAIL]`` formats.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

sys.path.insert(0, str(Path(__file__).parent))

from test_invariant_kill_rate import _MUTATION, TestCampaign  # noqa: E402

import audit_core.phases.p5_dynamic_analysis.metamorphic as mm  # noqa: E402
from audit_core.models import Mutant  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt  # noqa: E402
from audit_core.phases.p5_dynamic_analysis.differential_harness import (  # noqa: E402
    parse_unattributed_failures,
)
from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (  # noqa: E402
    run_invariant_kill_rate,
)

_KR = "audit_core.phases.p5_dynamic_analysis.invariant_kill_rate._run_harness"


class TestKillRateUnmeasuredMutant:
    @pytest.mark.parametrize("mutant_run", [
        ({}, "timed out"),
        ({}, ""),   # compile failure: forge --json printed no JSON
    ])
    def test_an_unreadable_mutant_run_is_not_run_not_survived(
            self, tmp_path: Path, mutant_run: tuple) -> None:
        tc = TestCampaign()
        repo = tc._repo(tmp_path)
        runs = [({"invariant_supplyConserved": "pass"}, ""), mutant_run]
        with patch("audit_core.runner.which", return_value="/usr/bin/forge"), \
             patch(_KR, side_effect=runs):
            r = run_invariant_kill_rate(
                repo, mutation=_MUTATION, suite=tc._suite(repo))
        assert r.perMutant[0].status == "not-run"
        assert r.mutantsScored == 0
        assert r.invariantKillRate is None
        assert r.unkilled == []
        assert r.degraded is True
        assert "NOT scored" in r.notes


_VAULT_NOARG = """pragma solidity ^0.8.13;
contract Vault {
    mapping(address => uint256) public balanceOf;
    function deposit(uint256 amount) external {
        balanceOf[msg.sender] += amount;
    }
}
"""

_VAULT_CTOR = """pragma solidity ^0.8.13;
interface IERC20 { function transferFrom(address,address,uint256) external returns (bool); }
contract Vault {
    IERC20 public immutable token;
    mapping(address => uint256) public balanceOf;
    constructor(IERC20 t) { require(address(t) != address(0), "zero"); token = t; }
    function deposit(uint256 amount) external {
        token.transferFrom(msg.sender, address(this), amount);
        balanceOf[msg.sender] += amount;
    }
}
"""


def _meta(repo: Path, src: str, forge_out: str) -> dict:
    (repo / "foundry.toml").write_text("[profile.default]\n")

    def fake_run(cmd, cwd, timeout=600, **_k):
        return subprocess.CompletedProcess(cmd, 1, forge_out, "")

    with patch.object(mm, "which", return_value="/usr/bin/forge"), \
         patch.object(mm, "run", side_effect=fake_run):
        return mm.run_metamorphic_harness(
            repo, target_contract="Vault", import_path="../../src/Vault.sol",
            source_text=src, enabled=True, families=["split-equivalence"])


class TestMetamorphicVerdict:
    @pytest.mark.parametrize("out", [
        "[FAIL: EvmError: Revert] testMetamorphic_split_deposit(uint256) "
        "(runs: 0, μ: 0, ~: 0)\nSuite result: FAILED. 0 passed; 1 failed\n",
        "[FAIL: `vm.assume` rejected too many inputs (65536 allowed)] "
        "testMetamorphic_split_deposit(uint256) (runs: 0, μ: 0, ~: 0)\n",
        "[FAIL. Reason: EvmError: Revert] testMetamorphic_split_deposit(uint256) "
        "(runs: 0, μ: 0, ~: 0)\n",
    ])
    def test_an_untagged_failure_is_undecided_not_relation_holds(
            self, tmp_path: Path, out: str) -> None:
        r = _meta(tmp_path, _VAULT_NOARG, out)
        assert r["campaign"]["ok"] is False
        assert r["campaign"]["unattributedFailures"]
        assert "UNDECIDED" in r["campaign"]["skippedReason"]
        assert r["summary"]["verdict"].startswith("undecided")

    def test_a_tagged_violation_is_still_a_violation(self, tmp_path: Path) -> None:
        r = _meta(tmp_path, _VAULT_NOARG,
                  "[FAIL: AUDITCORE-METAMORPHIC split-equivalence in deposit: "
                  "1 != 2] testMetamorphic_split_deposit(uint256) (runs: 3)\n")
        assert r["summary"]["verdict"] == "violations found"
        assert r["campaign"]["unattributedFailures"] == []


class TestMetamorphicHarness:
    def test_reverting_calls_reject_the_input_instead_of_passing(
            self, tmp_path: Path) -> None:
        _meta(tmp_path, _VAULT_NOARG, "[PASS] x() (runs: 1)\n1 tests passed\n")
        suite = next((tmp_path / "test").rglob("Metamorphic*.t.sol")).read_text()
        assert "vm.assume(okBulk && okSplit);" in suite
        assert ") return;" not in suite

    def test_every_family_uses_assume_not_an_early_return(self) -> None:
        src = """pragma solidity ^0.8.13;
contract Airdrop {
    mapping(address => uint256) public credited;
    mapping(address => bool) public claimed;
    function claim(uint256 amount) external {
        claimed[msg.sender] = true;
        credited[msg.sender] += amount;
    }
}
"""
        relations, _ = mm.derive_relations(src)
        suite = mm.generate_metamorphic_suite(
            target_contract="Airdrop", import_path="src/A.sol",
            relations=relations, candidates=mm.find_candidates(src),
            source_text=src)
        assert "vm.assume(" in suite
        assert ") return;" not in suite

    def test_a_constructor_with_parameters_is_not_generated(
            self, tmp_path: Path) -> None:
        r = _meta(tmp_path, _VAULT_CTOR, "")
        assert r["generated"] is False
        assert "constructor takes parameters" in r["skippedReason"]
        assert not list(tmp_path.rglob("Metamorphic*.t.sol"))
        assert r["summary"]["verdict"].startswith("not run")

    def test_an_abstract_target_is_not_generated(self) -> None:
        src = "abstract contract Vault { constructor() {} }"
        assert "abstract" in mm._undeployable_reason(src, "Vault")

    def test_a_parameterless_constructor_is_generated(self) -> None:
        src = "contract Vault { constructor() { } function f() external {} }"
        assert mm._undeployable_reason(src, "Vault") == ""


class TestUnattributedFailureFormats:
    @pytest.mark.parametrize("line", [
        "[FAIL: ZeroAddress()] test_a(uint256) (runs: 0)",
        "[FAIL. Reason: ZeroAddress()] test_a(uint256) (runs: 0)",
        "[FAIL] test_a() (gas: 1)",
    ])
    def test_each_forge_format_is_recognised(self, line: str) -> None:
        got = parse_unattributed_failures(line)
        assert [g["test"] for g in got] == ["test_a"]

    def test_a_tagged_divergence_is_not_unattributed(self) -> None:
        assert parse_unattributed_failures(
            "[FAIL: AUDITCORE-DIVERGENCE fee revert-parity in f] test_a()") == []


def _apply(line: str, m: Mutant) -> str:
    return line.replace(m.original, m.mutated, 1)


class TestMutationPlanner:
    @pytest.mark.parametrize("line", [
        "        uint256 price = (sqrtP * sqrtP) >> 192;",
        "        uint256 q = 1 << 96;",
        "        x >>= 2;",
        "        for (uint256 i = 0; i < n; i++) total = total + x[i];",
    ])
    def test_no_mutant_produces_a_malformed_operator(self, line: str) -> None:
        for m in mt._mutants_for_line("src/A.sol", 1, line):
            mutated = _apply(line, m)
            for bad in ("<>", "><", ">=>", "<=<", "i-+", "i+-", "><=", "<<=<"):
                assert bad not in mutated, (m.operator, mutated)

    def test_a_real_relation_beside_a_shift_still_gets_no_wrong_patch(self) -> None:
        # The first `>` in the raw line is inside `>>`, so the ROR mutant cannot
        # be applied faithfully and is not emitted.
        line = "        if ((x >> 8) > y) revert();"
        ops = [(m.operator, m.original) for m in mt._mutants_for_line("a", 1, line)]
        assert ("ROR", ">") not in ops

    def test_an_ordinary_relation_is_still_mutated(self) -> None:
        line = "        require(a >= b);"
        ops = {m.operator for m in mt._mutants_for_line("a", 1, line)}
        assert {"ROR", "BOR", "guard-removal"} <= ops


class TestMutationCampaignStillborn:
    def test_a_compile_failure_is_stillborn_not_killed(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {\n  uint x = a + b;\n}\n")
        mut = Mutant(id="M1", file="src/A.sol", line=2, operator="AOR",
                     original="+", mutated="-", snippet="uint x = a + b;")
        green = subprocess.CompletedProcess(
            [], 0, "Ran 3 tests for test/A.t.sol:ATest\n", "")
        broken = subprocess.CompletedProcess(
            [], 1, "", "Error: Compiler run failed:\nError (2314): ParserError\n")
        with patch.object(mt.runner, "run", side_effect=[green, broken]):
            verdicts, note, _ = mt._run_foundry_campaign(tmp_path, [mut], 0)
        assert "M1" not in verdicts
        assert "STILLBORN" in note

    def test_a_red_suite_on_the_mutant_is_still_a_kill(self, tmp_path: Path) -> None:
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "A.sol").write_text("contract A {\n  uint x = a + b;\n}\n")
        mut = Mutant(id="M1", file="src/A.sol", line=2, operator="AOR",
                     original="+", mutated="-", snippet="uint x = a + b;")
        green = subprocess.CompletedProcess(
            [], 0, "Ran 3 tests for test/A.t.sol:ATest\n", "")
        red = subprocess.CompletedProcess(
            [], 1, "Ran 3 tests for test/A.t.sol:ATest\n[FAIL: x] test_a()\n", "")
        with patch.object(mt.runner, "run", side_effect=[green, red]):
            verdicts, _, _ = mt._run_foundry_campaign(tmp_path, [mut], 0)
        assert verdicts == {"M1": "killed"}

    @pytest.mark.parametrize(("out", "baseline", "expected"), [
        ("No tests match the provided pattern", 3, True),
        ("garbled", 3, True),
        ("garbled", None, False),
        ("Ran 2 tests for t:T\n", 3, False),
    ])
    def test_is_stillborn_run(self, out: str, baseline: int | None,
                              expected: bool) -> None:
        assert mt.is_stillborn_run(out, baseline) is expected
