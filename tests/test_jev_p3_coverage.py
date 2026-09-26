"""Jev 3.17: coverage blind-spot priority from the untested body (#3839)."""

from __future__ import annotations

import copy
import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p3_automated_triage.coverage_analysis import (
    jev_score_review_targets,
    prioritise_review_targets,
)

NEUTRAL = """pragma solidity ^0.8.20;
contract Neutral {
    mapping(address => uint256) bal;
    function withdraw(uint256 a) external {
        bal[msg.sender] -= a;
        payable(msg.sender).transfer(a);
    }
}
"""
FEE = """pragma solidity ^0.8.20;
contract FeeMath {
    function feeBps() external pure returns (uint256) {
        return 30;
    }
}
"""


def _setup(tmp_path: Path):
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Neutral.sol").write_text(NEUTRAL)
    (repo / "src" / "FeeMath.sol").write_text(FEE)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    targets = prioritise_review_targets(["src/FeeMath.sol", "src/Neutral.sol"], [], {})
    zfun = [{"file": "src/Neutral.sol", "function": "withdraw", "line": 4, "hits": 0},
            {"file": "src/FeeMath.sol", "function": "feeBps", "line": 3, "hits": 0}]
    return repo, out, targets, zfun


def test_no_key_targets_unchanged(tmp_path):
    repo, out, targets, zfun = _setup(tmp_path)
    before = copy.deepcopy(targets)
    assert jev_score_review_targets(repo, targets, zfun, out) == before
    # today: the Fee file outranks the fund-moving one
    assert before[0]["file"] == "src/FeeMath.sol" and before[0]["priority"] == "critical"
    assert next(t for t in before if t["file"] == "src/Neutral.sol")["priority"] == "high"


def test_uncovered_withdraw_outranks_fee_view(tmp_path):
    repo, out, targets, zfun = _setup(tmp_path)

    def fn(name, q, state):
        return 3 if "withdraw" in json.dumps(state) else 0
    with jev.override_transport(StubTransport(fn)):
        got = jev_score_review_targets(repo, targets, zfun, out)
    assert [t["file"] for t in got] == ["src/Neutral.sol", "src/FeeMath.sol"]
    assert got[0]["priority"] == "critical" and got[0]["heuristicValue"] == "high"
    assert got[1]["priority"] == "high" and got[1]["heuristicValue"] == "critical"
    assert jev.is_decision_id(got[0]["jevDecisionId"])
    ids = {r["id"] for r in jev.load_decisions(out.parent)}
    assert got[0]["jevDecisionId"] in ids
