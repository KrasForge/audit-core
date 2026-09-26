"""Jev 3.14: the true-positive fact in the declarative promotion rules (#3822)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.correlation_rules import run_correlation

SA = {"runs": [{"tool": "slither", "findings": [
    {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 10},
    {"detector": "unused-state", "file": "src/Vault.sol", "line": 20},
]}]}
TM = {"reviewQueue": [{"entryPoint": "Vault.withdraw"}]}


def _decisions(c) -> dict[str, str]:
    return {e.detector: e.decision for e in (*c.promoted, *c.needsReview, *c.blocked)}


def test_no_triage_probabilities_unchanged():
    base = run_correlation(SA, TM)
    with_triage = run_correlation(SA, TM, triage={"suspicious": [
        {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 10}]})
    assert base.to_dict() == with_triage.to_dict()
    assert _decisions(base) == {"reentrancy-no-eth": "promote", "unused-state": "promote"}
    assert "heuristicValue" not in str(base.to_dict())


def test_tp_fact_splits_two_findings_in_one_review_lane_file():
    triage = {"confirmedLeads": [
        {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 10,
         "jevProbability": 0.9, "jevDecisionId": "JEV-aaaaaaaaaaaa"}],
        "suspicious": [
        {"detector": "unused-state", "file": "src/Vault.sol", "line": 20,
         "jevProbability": 0.1, "jevDecisionId": "JEV-bbbbbbbbbbbb"}]}
    c = run_correlation(SA, TM, triage=triage)
    assert _decisions(c) == {"reentrancy-no-eth": "promote", "unused-state": "needs-review"}
    rows = {e.detector: e for e in (*c.promoted, *c.needsReview)}
    assert rows["unused-state"].heuristicValue == "promote"
    assert rows["unused-state"].jevDecisionId == "JEV-bbbbbbbbbbbb"
    assert any("true_positive" in w for w in rows["reentrancy-no-eth"].why)
