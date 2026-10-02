"""Row 3.16 (#3834): the synthesis queue Score and the invariant / leaf pairings."""

from __future__ import annotations

import copy

from tests import test_jev_p3 as base

_reset = base._reset
keyless = base.keyless
stub = base.stub
repo = base.repo
out = base.out

THREAT = {
    "reviewQueue": [{"entryPoint": "Vault.total", "priority": 1},
                    {"entryPoint": "Vault.withdraw", "priority": 2}],
    "attackTrees": [{"id": "t1", "root": {"goal": "root", "children": [
        {"goal": "drain vault through reentrant withdraw callback"},
        {"goal": "manipulate oracle price feed"}]}}],
}
INVARIANTS = {"accounting": [
    {"id": "I-1", "description": "balances sum to the vault balance", "related": ["withdraw"]},
    {"id": "I-2", "description": "owner is never zero", "related": []},
]}
TRIAGE = {"confirmedLeads": [
    {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 14,
     "reason": "reentrant withdraw callback drain vault", "matchesRiskCluster": "",
     "category": "", "jev": {"truePositive": {"decisionId": "JEV-00000000000000d1",
                                              "primitive": "noul", "answer": 0.9,
                                              "probability": 0.9}}},
]}


def _synth(repo=None, out=None, triage=TRIAGE):
    from audit_core.phases.p3_automated_triage.triage_output import run_phase3_synthesis

    res = run_phase3_synthesis(copy.deepcopy(triage), {}, {}, {}, copy.deepcopy(THREAT),
                               copy.deepcopy(INVARIANTS), {}, output_dir=out, repo=repo)
    res.get("meta", {}).pop("date", None)
    return res


def test_synthesis_keyless_is_unchanged(keyless, repo, out):
    assert _synth(repo, out) == _synth()


def test_queue_score_orders_by_the_code(stub, repo, out):
    def urgency(name, state, q):
        return 4.0 if "withdraw" in state["function"] else 0.0

    stub.answers = {"reviewUrgency": urgency}
    q = _synth(repo, out)["reviewPriorityQueue"]
    assert [e["entryPoint"] for e in q] == ["Vault.withdraw", "Vault.total"]
    top = q[0]
    assert top["finalPriority"] == 98 + 8
    assert top["jev"]["finalPriority"]["applied"] is True
    assert isinstance(top["jev"]["finalPriority"]["heuristicValue"], int)
    state = next(s for s, qs, _ in stub.calls if "reviewUrgency" in qs and
                 "withdraw" in s["function"])
    assert state["leads"][0]["truePositive"] == 0.9


def test_invariant_pairing_vetoes_and_adds(stub, repo, out):
    stub.answers = {"invariant": lambda n, s, q: 0.1 if n.endswith("inv0") else 0.95}
    threatened = _synth(repo, out)["threatenedInvariants"]
    assert [t["invariantId"] for t in threatened] == ["I-2"]
    rec = threatened[0]["jev"]["threateningFindings"][0]
    assert rec["heuristicValue"] is False


def test_leaf_coverage_follows_the_answers(stub, repo, out):
    stub.answers = {"leaf": lambda n, s, q: 0.05 if n.endswith("leaf0") else 0.5}
    cov = _synth(repo, out)["attackTreeCoverage"]["t1"]
    assert cov["covered"] == 0
    assert "drain vault through reentrant withdraw callback" in cov["uncoveredLeaves"]
    rec = cov["jev"]["covered"]["drain vault through reentrant withdraw callback"]
    assert rec["heuristicValue"] is True and rec["applied"] is True
    # unknown answers keep the word test
    assert "manipulate oracle price feed" not in cov["jev"]["covered"] or \
        cov["jev"]["covered"]["manipulate oracle price feed"]["applied"] is False
