"""Two engines that ran and decided nothing. (#3310, #3315)

`invariant_discharge` had z3 installed, ran, and considered 0 candidates because
its only input was keyed on protocol shape. `correlate` produced explainable
promote/needs-review/blocked verdicts over 435 findings and nothing read them,
while a second imperative engine computed different numbers over the same set.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pytest

from audit_core.phases.p3_automated_triage.triage_output import apply_correlation
from audit_core.phases.p5_dynamic_analysis.invariant_discharge import (
    HAS_Z3,
    _family_candidates,
    classify,
    run_invariant_discharge,
)

LEDGER_SRC = """
contract T {
  mapping(address => uint256) public bal;
  IERC20 public token;
  function deposit(uint256 a) external { bal[msg.sender] += a; }
}
"""

TRIAGE = {
    "confirmedLeads": [
        {"detector": "reentrancy", "file": "V.sol", "line": 10},
        {"detector": "gas", "file": "V.sol", "line": 20},
    ],
    "suspicious": [{"detector": "oracle", "file": "V.sol", "line": 30}],
    "dismissed": [],
}
CORRELATION = {
    "promoted": [{"decision": "promote", "detector": "reentrancy", "file": "V.sol",
                  "line": 10, "why": ["always_promote_detector(reentrancy)"]}],
    "blocked": [{"decision": "blocked", "detector": "gas", "file": "V.sol",
                 "line": 20, "why": ["never_promote_detector(gas)"]}],
    "needsReview": [{"decision": "needs-review", "detector": "oracle",
                     "file": "V.sol", "line": 30,
                     "why": ["threat_review_lane(V.sol)"]}],
}


needs_z3 = pytest.mark.skipif(not HAS_Z3, reason="z3 not installed")


class TestDischargeGetsCandidates:
    def test_the_structural_families_are_a_candidate_source(self) -> None:
        """The shape-keyed derivation leaves 79% of real targets with zero
        candidates, so z3 sat idle on four out of five audits."""
        cands = _family_candidates(LEDGER_SRC)
        assert [c["id"] for c in cands] == ["fam-solvency"]
        assert all(c["machineCheckable"] for c in cands)
        assert all(c["source"] == "invariant_families" for c in cands)

    def test_no_source_text_contributes_nothing(self) -> None:
        assert _family_candidates("") == []

    def test_a_family_with_no_lowering_is_not_counted(self) -> None:
        """Counting it would inflate `candidatesConsidered` with something no
        solver ever saw."""
        assert all(c["expression"] for c in _family_candidates(LEDGER_SRC))

    @needs_z3
    def test_discharge_considers_them(self) -> None:
        empty = run_invariant_discharge({"candidateInvariants": []})
        with_families = run_invariant_discharge(
            {"candidateInvariants": []}, LEDGER_SRC,
        )
        assert empty.candidatesConsidered == 0
        assert with_families.candidatesConsidered >= 1
        assert with_families.machineCheckable >= 1

    @needs_z3
    def test_the_shape_keyed_derivation_still_contributes(self) -> None:
        """This adds a source rather than replacing one."""
        out = run_invariant_discharge(
            {"candidateInvariants": [
                {"id": "shape-1", "expression": "a <= b", "machineCheckable": True},
            ]},
            LEDGER_SRC,
        )
        ids = {v.id for v in out.verdicts}
        assert "shape-1" in ids
        assert "fam-solvency" in ids


@needs_z3
class TestVacuityIsDecidable:
    def test_a_parenthesised_expression_is_parsed(self) -> None:
        """The SpecIR lowering emits fully-parenthesised expressions, and the
        splitter only saw a comparator at depth 0 — so every structural family
        reached the solver as "unparsed"."""
        assert classify("(handler.heldTotal() >= handler.ledgerTotal())") != "unparsed"

    def test_a_vacuous_family_is_reported_as_a_tautology(self) -> None:
        """"is this property vacuous?" is exactly the question worth asking of a
        generated family before it ships."""
        assert classify("(handler.ledgerTotal() >= 0)") == "tautology"
        assert classify("(handler.x() <= handler.x())") == "tautology"

    def test_a_real_family_is_contingent_not_vacuous(self) -> None:
        assert classify("(handler.heldTotal() >= handler.ledgerTotal())") == "contingent"

    def test_an_impossible_bound_is_a_contradiction(self) -> None:
        assert classify("(handler.x() < 0)") == "contradiction"


class TestCorrelationDrivesTheQueue:
    def test_each_finding_carries_the_verdict_and_its_provenance(self) -> None:
        out = apply_correlation(TRIAGE, CORRELATION)
        lead = out["confirmedLeads"][0]
        assert lead["correlationDecision"] == "promote"
        assert lead["correlationWhy"] == ["always_promote_detector(reentrancy)"]

    def test_a_blocked_verdict_actually_suppresses(self) -> None:
        """The only mechanism that can suppress a finding had no effect at all."""
        out = apply_correlation(TRIAGE, CORRELATION)
        assert [x["detector"] for x in out["confirmedLeads"]] == ["reentrancy"]
        assert out["dismissed"][0]["detector"] == "gas"
        assert "never_promote_detector(gas)" in out["dismissed"][0]["dismissalReason"]

    def test_a_disagreement_is_recorded_not_silently_resolved(self) -> None:
        """The docstring claims the two engines "stay in lock-step"; a real run
        showed they do not, and preferring one silently would hide that again."""
        corr = {"needsReview": [
            {"decision": "needs-review", "detector": "reentrancy",
             "file": "V.sol", "line": 10, "why": ["threat_review_lane(V.sol)"]},
        ]}
        out = apply_correlation(TRIAGE, corr)
        disagreements = out["correlationApplied"]["disagreements"]
        assert len(disagreements) == 1
        assert disagreements[0]["imperative"] == "promote"
        assert disagreements[0]["ruleset"] == "needs-review"

    def test_agreement_is_stated_too(self) -> None:
        note = apply_correlation(TRIAGE, CORRELATION)["correlationApplied"]["note"]
        assert "agree on every matched finding" in note

    def test_an_unmatched_finding_is_left_alone(self) -> None:
        """The two engines number findings independently, so the join is on
        locus. A finding the ruleset never saw keeps its imperative verdict."""
        out = apply_correlation(
            {"confirmedLeads": [{"detector": "x", "file": "Z.sol", "line": 1}],
             "suspicious": [], "dismissed": []},
            CORRELATION,
        )
        assert out["confirmedLeads"][0] == {
            "detector": "x", "file": "Z.sol", "line": 1,
        }

    def test_no_correlation_artifact_is_a_no_op(self) -> None:
        assert apply_correlation(TRIAGE, None) == TRIAGE
        assert "correlationApplied" not in apply_correlation(TRIAGE, {})


class TestCorrelationVerdictCarriesTheLine:
    """`CorrelationEntry` had no `line`, so every verdict `run_correlation`
    produced was keyed at line 0 and matched no real triage row; the hand-built
    fixtures above carried a `line` the artefact never did. (#3900)"""

    @staticmethod
    def _correlation() -> dict:
        from audit_core.phases.p3_automated_triage.correlation_rules import (
            run_correlation,
        )
        static = {"runs": [{"findings": [
            {"id": "F1", "detector": "reentrancy-benign", "file": "V.sol",
             "line": 42},
        ]}]}
        return run_correlation(static).to_dict()

    def test_the_entry_carries_the_finding_line(self) -> None:
        corr = self._correlation()
        assert corr["blocked"][0]["line"] == 42

    def test_a_blocked_verdict_at_the_same_line_suppresses(self) -> None:
        triage = {"confirmedLeads": [
            {"detector": "reentrancy-benign", "file": "V.sol", "line": 42},
        ], "suspicious": [], "dismissed": []}
        out = apply_correlation(triage, self._correlation())
        assert out["confirmedLeads"] == []
        assert out["dismissed"][0]["line"] == 42
        assert out["correlationApplied"]["disagreements"] == []

    def test_a_lead_at_another_line_is_untouched(self) -> None:
        lead = {"detector": "reentrancy-benign", "file": "V.sol", "line": 43}
        triage = {"confirmedLeads": [lead], "suspicious": [], "dismissed": []}
        out = apply_correlation(triage, self._correlation())
        assert out["confirmedLeads"] == [lead]
        assert out["correlationApplied"]["blockedSuppressed"] == 0
