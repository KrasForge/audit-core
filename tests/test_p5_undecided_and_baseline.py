"""p5: five producers that reported an outcome they had not measured.

All five are the same failure viewed from a different tool, and every one of
them was found on a single engagement (Web3Bugs 039 / Swivel, Code4rena
2021-09):

- **#3526** — p2 authored 67 compilable invariant expressions, the apply tool
  reported writing all 67, and no p5 consumer ever opened the receipt. So
  ``consolidate`` saw 1 of 59 machine-checkable and ``formal_verify`` reported
  "0 of 59 carried a machine-checkable expression". True, and causally wrong:
  the expressions were on disk in the same directory.
- **#3527** — ``differential_harness`` skipped with "the target hard-wires its
  token", a positive claim about the interface that the source refutes.
- **#3528** — halmos / certora / scribble each returned success while
  ``test-results.json`` came out holding zero occurrences of their names.
- **#3529** — ``incentive_sim`` returned all-zero with ``degraded: false``.
- **#3530** — a mutation campaign whose baseline executes 0 tests scores every
  mutant as surviving and reports a **0% kill rate**, the most alarming number a
  mutation report can carry, from a run that measured nothing.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.dyn_dedupe import UNDECIDED_RESULT, record_undecided
from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt
from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
    build,
    merge_expression_receipt,
)

# ── #3526 — the apply receipt is read, not only written ─────────────────


def _p2_invariants(n: int) -> dict:
    return {
        "accounting": [
            {"id": f"INV-{i:03d}",
             "description": f"totalSupply tracks deposits {i}",
             "expression": ""}
            for i in range(1, n + 1)
        ],
    }


def _receipt(n: int) -> dict:
    return {
        "applied": [
            {"invariantId": f"INV-{i:03d}",
             "expression": f"assertEq(totalSupply(), deposits{i}())"}
            for i in range(1, n + 1)
        ],
        "inserted": [],
    }


class TestExpressionReceiptIsRead:
    """#3526 — the receipt carries the expressions when the write-back did not."""

    def test_receipt_expressions_land_on_the_p2_records(self):
        merged = merge_expression_receipt(_p2_invariants(3), _receipt(3))
        exprs = [r["expression"] for r in merged["accounting"]]
        assert all(exprs), (
            "an expression the apply tool recorded must reach the record it "
            "was authored for, even when invariants.json never got the write"
        )

    def test_an_expression_already_on_the_record_wins(self):
        data = _p2_invariants(1)
        data["accounting"][0]["expression"] = "assertGe(a, b)"
        merged = merge_expression_receipt(data, _receipt(1))
        assert merged["accounting"][0]["expression"] == "assertGe(a, b)", (
            "invariants.json is authoritative for a field it actually carries"
        )

    def test_consolidation_gains_the_machine_checkable_properties(self):
        """The bug's whole cost: 0 machine-checkable becomes N."""
        without = build({"invariants": _p2_invariants(4)})
        with_receipt = build({
            "invariants": _p2_invariants(4),
            "invariant_expression_apply": _receipt(4),
        })
        n_without = sum(
            1 for i in without.invariants if str(i.expression or "").strip())
        n_with = sum(
            1 for i in with_receipt.invariants if str(i.expression or "").strip())
        assert n_without == 0
        assert n_with > n_without

    def test_a_missing_or_malformed_receipt_is_a_no_op(self):
        base = _p2_invariants(2)
        for junk in (None, {}, [], "receipt", {"applied": "nope"}):
            assert merge_expression_receipt(base, junk)["accounting"] == \
                base["accounting"]


# ── #3527 — a skip states what was checked, not a fact about the target ─


#: The reported shape: two token addresses in one signature, and neither is
#: NAMED for a token. `u` is the underlying, `c` the cToken.
_SWIVEL_MARKETPLACE = """
pragma solidity 0.8.4;

interface IErc20 { function transferFrom(address, address, uint256) external; }

contract MarketPlace {
    function createMarket(address u, uint256 m, address c, string memory n)
        external returns (bool)
    {
        IErc20(u).transferFrom(msg.sender, address(this), m);
        markets[u][m] = Market(c, n);
        return true;
    }
}
"""


class TestTokenInjectionUsesEvidence:
    """#3527 — a single-letter parameter defeats a naming convention, and the
    tool turned that into a positive claim about the interface."""

    def test_a_parameter_used_as_a_token_is_found(self):
        from audit_core.phases.p5_dynamic_analysis.differential_harness import (
            find_injection,
        )
        inj = find_injection(_SWIVEL_MARKETPLACE)
        assert inj is not None, (
            "the source refutes 'no external function takes an asset/token "
            "address' on the first matching signature"
        )
        assert inj.function == "createMarket"
        assert inj.param_index == 0

    def test_a_genuinely_hardwired_token_still_finds_nothing(self):
        from audit_core.phases.p5_dynamic_analysis.differential_harness import (
            find_injection,
        )
        src = """
        pragma solidity 0.8.4;
        contract Vault {
            function poke(address who, uint256 n) external { owners[who] = n; }
        }
        """
        assert find_injection(src) is None, "zero false positives still holds"

    def test_the_skip_reason_says_undecided_not_hardwired(self, tmp_path):
        from audit_core.phases.p5_dynamic_analysis.differential_harness import (
            run_differential_harness,
        )
        result = run_differential_harness(
            tmp_path, target_contract="Vault", import_path="src/Vault.sol",
            source_text="contract Vault { function poke(uint256 n) external {} }",
            skip_tools=True)
        reason = str(result.get("skippedReason") or "")
        assert reason, "an unrun differential must say why"
        assert "hard-wires its token" not in reason, (
            "a wrong reason is worse than no reason: it forecloses the follow-up"
        )
        assert "UNDECIDED" in reason
        assert "could not determine" in reason

    def test_an_empty_matrix_does_not_read_as_a_source(self, tmp_path):
        """Citing a file you have just called empty lends the skip an air of
        evidence it does not have."""
        from audit_core.phases.p5_dynamic_analysis.differential_harness import (
            run_differential_harness,
        )
        result = run_differential_harness(
            tmp_path, token_compat={"matrix": []}, skip_tools=True)
        source = str(result.get("matrixSource") or "")
        assert not source or "EMPTY" in source


# ── #3528 / #3529 — a tool that decided nothing says so, by name ────────


class TestUndecidedIsRecorded:
    """A tool with zero runs must be findable in the artifact it wrote to."""

    def test_the_tool_is_named_in_test_results(self):
        data = record_undecided({}, "halmos", "no invariant carried an "
                                "expression", lane="formal")
        assert "halmos" in json.dumps(data), (
            "test-results.json held zero occurrences of 'halmos' while the "
            "tool's own return reported success"
        )

    def test_zero_runs_is_degraded(self):
        data = record_undecided({}, "incentive-simulation", "no scenario ran",
                                lane="adversarial")
        assert data["degraded"] is True
        assert data["skippedReason"]

    def test_the_row_is_neither_a_pass_nor_a_fail(self):
        data = record_undecided({}, "certora", "no rule was checked")
        assert data["testRuns"][0]["result"] == UNDECIDED_RESULT
        assert UNDECIDED_RESULT not in {"pass", "fail"}

    def test_the_method_stays_on_the_schema(self):
        """The row exists to be READ; an off-schema method fails validation."""
        valid = {"unit", "fork", "invariant-fuzz", "stateful-fuzz",
                 "differential", "formal", "adversarial"}
        for lane in ("", "formal", "adversarial"):
            data = record_undecided({}, "t", "r", lane=lane)
            assert data["testRuns"][0]["method"] in valid

    def test_two_tools_each_get_their_own_row(self):
        data = record_undecided({}, "halmos", "nothing decided")
        data = record_undecided(data, "scribble", "nothing decided")
        tools = {r["tool"] for r in data["testRuns"]}
        assert tools == {"halmos", "scribble"}
        assert "halmos" in data["skippedReason"]
        assert "scribble" in data["skippedReason"]

    def test_folding_the_same_undecided_run_twice_does_not_duplicate(self):
        data = record_undecided({}, "halmos", "nothing decided")
        data = record_undecided(data, "halmos", "nothing decided")
        assert len(data["testRuns"]) == 1


def test_halmos_fold_records_an_undecided_run(tmp_path: Path):
    from audit_core.phases.p5_dynamic_analysis.halmos_harness import (
        fold_into_test_results,
    )
    folded = fold_into_test_results(
        None, {"tool": "halmos", "ran": True, "testRuns": [],
               "violations": [], "provenProperties": [],
               "skippedReason": "no invariant carried an expression"})
    assert folded["degraded"] is True
    assert any(r.get("tool") == "halmos" for r in folded["testRuns"])


def test_incentive_fold_records_an_undecided_run():
    from audit_core.phases.p5_dynamic_analysis.incentive_simulation import (
        fold_into_test_results,
    )
    folded = fold_into_test_results(None, {"strategies": [], "testRuns": []})
    assert folded["degraded"] is True, (
        "testRuns: 0 beside degraded: false is the one shape the p5 skill says "
        "must never read as clean"
    )
    assert any("incentive" in str(r.get("tool", "")) for r in folded["testRuns"])


# ── #3530 — a baseline that executed nothing is not a 0% kill rate ──────


class TestBaselineTestCount:
    """A mutation score needs a denominator someone measured."""

    def test_forge_per_suite_headers_are_summed(self):
        out = ("Ran 12 tests for test/A.t.sol:A\n"
               "Ran 8 tests for test/B.t.sol:B\n")
        assert mt.executed_test_count(out) == 20

    def test_the_closing_rollup_is_read(self):
        out = "Ran 2 test suites in 1.2s (1.0s CPU time): 60 tests passed, " \
              "0 failed, 0 skipped (60 total tests)"
        assert mt.executed_test_count(out) == 60

    def test_a_filter_that_matched_nothing_reads_as_zero(self):
        assert mt.executed_test_count("No tests match the provided pattern") == 0

    def test_unreadable_output_is_none_not_zero(self):
        """Forge's wording moves between releases; a parser miss must not
        become a refusal, and must never be mistaken for 'zero tests ran'."""
        assert mt.executed_test_count("") is None
        assert mt.executed_test_count("some future summary format") is None

    def test_an_empty_baseline_blocks_the_campaign(self, tmp_path, monkeypatch):
        """The reported bug: an anchored `--match-test '^name$'` matches
        nothing (forge matches the SIGNATURE, `name()`), every mutant 'passes',
        and 80/80 survive at a vacuous 0%."""
        class _Empty:
            returncode = 0
            stdout = "No tests match the provided pattern"
            stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Empty())
        from audit_core.models import Mutant
        mut = Mutant(file="src/V.sol", line=1, operator="AOR",
                     original="+", mutated="-", snippet="a + b")
        verdicts, note, tests = mt._run_foundry_campaign(tmp_path, [mut], 10)
        assert verdicts == {}, "no mutant may be scored against an empty baseline"
        assert tests == 0
        assert "0 tests" in note
        assert "broken invocation" in note
        assert "SIGNATURE" in note

    def test_an_unreadable_count_still_runs_but_says_so(self, tmp_path,
                                                       monkeypatch):
        """Point 1 of the fix is an assertion, not a new way to refuse."""
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V { uint256 x = a + b; }\n")

        class _Green:
            returncode = 0
            stdout = stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Green())
        from audit_core.models import Mutant
        mut = Mutant(file="src/V.sol", line=1, operator="AOR",
                     original="+", mutated="-", snippet="a + b")
        verdicts, note, tests = mt._run_foundry_campaign(tmp_path, [mut], 10)
        assert verdicts, "an unreadable count must not block the campaign"
        assert tests is None
        assert "could NOT be read" in note

    def test_the_count_travels_with_the_score(self, tmp_path, monkeypatch):
        src = tmp_path / "src"
        src.mkdir()
        (src / "V.sol").write_text("contract V { uint256 x = a + b; }\n")
        (tmp_path / "foundry.toml").write_text("[profile.default]\n")

        class _Green:
            returncode = 0
            stdout = "Ran 30 tests for test/V.t.sol:VTest\n"
            stderr = ""

        monkeypatch.setattr(mt.runner, "run", lambda *a, **k: _Green())
        monkeypatch.setattr(mt.runner, "which", lambda n: "/usr/bin/forge")
        result = mt.run_mutation_testing(
            tmp_path, output_dir=tmp_path / "out", run_campaign=True,
            max_mutants=2)
        assert result["baselineTestsExecuted"] == 30, (
            "a vacuous run must be visible in the output, not only in the score"
        )


def test_invariant_kill_rate_refuses_an_empty_baseline(tmp_path, monkeypatch):
    """The same gate on the derivation-layer score: `--match-path` matching no
    test would read as 100% survival for audit-core's own invariants."""
    from audit_core.phases.p5_dynamic_analysis import invariant_kill_rate as ikr

    (tmp_path / "foundry.toml").write_text("[profile.default]\n")
    # A concrete binder, so the run reaches the empty-BASELINE gate this test is
    # about rather than the earlier "nothing instantiates the suite" one. (#3372)
    tests = tmp_path / "test"
    tests.mkdir()
    (tests / "Bind.t.sol").write_text(
        "contract Bind is ConsolidatedInvariants {}\n")
    monkeypatch.setattr(ikr.runner, "which", lambda n: "/usr/bin/forge")
    monkeypatch.setattr(
        ikr, "_run_harness", lambda repo, path, timeout=None: ({}, "", 0.0))

    suite = {
        "testDir": str(tmp_path / "audit-core-tests"),
        "files": [{"engine": "foundry", "path": "Inv.t.sol"}],
        "properties": [{"id": "P1", "function": "invariant_p1"}],
    }
    mutation = {"mutants": [
        {"id": "M0001", "file": "src/V.sol", "line": 1, "operator": "AOR",
         "original": "+", "mutated": "-", "snippet": "a + b"},
    ]}
    result = ikr.run_invariant_kill_rate(
        tmp_path, mutation=mutation, suite=suite)
    assert result.invariantKillRate is None, (
        "unmeasured, never zero: 'our invariants kill 0%' and 'we never "
        "measured' are opposite conclusions"
    )
    assert result.degraded is True
    assert "0 tests" in result.skippedReason
