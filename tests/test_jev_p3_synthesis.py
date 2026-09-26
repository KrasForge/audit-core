"""Jev 3.15 / 3.16: review-queue additions and the synthesis rankers (#3826, #3834)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.models import ConfirmedLead, SuspiciousItem, Triage
from audit_core.phases.p3_automated_triage.triage_output import (
    REVIEW_PRIORITY_LEVELS,
    build_review_queue_additions,
    run_phase3_synthesis,
)

SRC = """pragma solidity ^0.8.20;
contract Vault {
    function withdraw(uint256 a) external {
        payable(msg.sender).transfer(a);
    }
}
"""


# ── 3.15 ──────────────────────────────────────────────────────────────────


def _triage(p_a=None, p_b=None):
    def lead(file, p, did):
        kw = {} if p is None else {"jevProbability": p, "jevDecisionId": did}
        return ConfirmedLead(detector="d", file=file, line=3, reason="r", **kw)
    return Triage(confirmedLeads=[lead("src/A.sol", p_a, "JEV-aaaaaaaaaaaa"),
                                  lead("src/B.sol", p_b, "JEV-bbbbbbbbbbbb")])


def test_additions_unchanged_without_probabilities():
    adds = build_review_queue_additions(_triage())
    assert [a["priority"] for a in adds] == [1, 1]
    assert all("heuristicValue" not in a for a in adds)


def test_additions_scored_from_probabilities():
    t = _triage(0.1, 0.95)
    t.suspicious.append(SuspiciousItem(detector="e", file="src/A.sol", line=9,
                                       jevProbability=0.2, jevDecisionId="JEV-cccccccccccc"))
    adds = build_review_queue_additions(t)
    assert adds[0]["entryPoint"].startswith("src/B.sol")  # the strong lead first
    assert adds[0]["priority"] < adds[1]["priority"] <= REVIEW_PRIORITY_LEVELS
    assert all(a["heuristicValue"] == 1 for a in adds)
    a_row = next(a for a in adds if a["entryPoint"].startswith("src/A.sol"))
    assert a_row["jevProbability"] == pytest.approx(1 - 0.9 * 0.8)
    assert a_row["jevDecisionIds"] == ["JEV-aaaaaaaaaaaa", "JEV-cccccccccccc"]


# ── 3.16 ──────────────────────────────────────────────────────────────────


TM = {
    "reviewQueue": [{"entryPoint": "Vault.withdraw", "priority": 3},
                    {"entryPoint": "Other.f", "priority": 3}],
    "attackTrees": [{"id": "t1", "root": {"goal": "drain", "children": [
        {"goal": "withdraw more than deposited balance"},
        {"goal": "manipulate oracle price feed"}]}}],
}
INV = {"accounting": [{"id": "INV-1", "description": "sum of balances equals assets",
                       "related": ["withdraw"]}]}
TRIAGE = {"confirmedLeads": [{"detector": "arbitrary-send", "file": "src/Vault.sol",
                              "line": 4, "reason": "withdraw sends ether",
                              "jevProbability": 0.9}]}


def _synth(tmp_path: Path):
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(SRC)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    return run_phase3_synthesis(TRIAGE, {}, {}, {}, TM, INV, {}, output_dir=out), out.parent


def test_no_key_synthesis_has_no_jev_fields(tmp_path):
    res, root = _synth(tmp_path)
    blob = json.dumps({k: res[k] for k in ("threatenedInvariants", "attackTreeCoverage",
                                             "reviewPriorityQueue") if k in res})
    assert "jev" not in blob.lower() and "heuristicValue" not in blob
    assert not (root / jev.DECISIONS_FILE).exists()


def _fn(name, q, state):
    if name.endswith(".inv0"):
        return 0.1  # the token test's match is rejected
    if name.endswith(".leaf1"):
        return 0.9  # the oracle leaf is judged covered
    if name == "priority":
        entry = state["entry"]["entryPoint"]
        return 4 if entry == "Other.f" else 0
    return 0.0


def test_pairings_and_queue_score(tmp_path):
    with jev.override_transport(StubTransport(_fn)):
        res, root = _synth(tmp_path)
    inv = res["threatenedInvariants"]
    assert inv and inv[0]["threateningFindings"] == [] and inv[0]["heuristicValue"]
    cov = res["attackTreeCoverage"]["t1"]
    assert "manipulate oracle price feed" not in cov["uncoveredLeaves"]
    assert cov["heuristicValue"]["uncoveredLeaves"]
    q = res["reviewPriorityQueue"]
    assert q[0]["entryPoint"] == "Other.f"
    assert all("heuristicValue" in e and jev.is_decision_id(e["jevDecisionId"]) for e in q)
    assert not [i for i in jev.validation_issues(root, env={}) if i[0] == "error"]
