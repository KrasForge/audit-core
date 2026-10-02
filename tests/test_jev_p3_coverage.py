"""Row 3.17 (#3839): coverage blind spots ranked from the uncovered body."""

from __future__ import annotations

import pytest

from tests import test_jev_p3 as base

_reset = base._reset
keyless = base.keyless
stub = base.stub
out = base.out

FEE = """pragma solidity ^0.8.0;
contract FeeMath {
    function feeOf(uint256 a) external pure returns (uint256) { return a / 100; }
}
"""
CORE = """pragma solidity ^0.8.0;
contract Core {
    mapping(address => uint256) public bal;
    function withdraw(uint256 a) external {
        bal[msg.sender] -= a;
        payable(msg.sender).transfer(a);
    }
}
"""


@pytest.fixture
def cov_repo(tmp_path):
    r = tmp_path / "cov"
    (r / "src").mkdir(parents=True)
    (r / "src" / "FeeMath.sol").write_text(FEE)
    (r / "src" / "Core.sol").write_text(CORE)
    return r


def _targets():
    from audit_core.phases.p3_automated_triage.coverage_analysis import prioritise_review_targets

    return prioritise_review_targets(["src/FeeMath.sol", "src/Core.sol"], [], {})


def _value(name, state, q):
    return 4.0 if any("transfer" in b for b in state["functions"].values()) else 0.0


def test_heuristic_ranks_the_fee_view_first():
    t = _targets()
    assert [x["priority"] for x in t] == ["critical", "high"]


def test_blind_spots_keyless_is_unchanged(keyless, cov_repo, out, monkeypatch):
    from audit_core.phases.p3_automated_triage import coverage_analysis as ca

    fixed = _targets()
    monkeypatch.setattr(ca, "prioritise_review_targets", lambda *a, **k: [dict(t) for t in fixed])
    res = ca.run_coverage_analysis(cov_repo, {}, {}, output_dir=out, skip_tools=True)
    assert res["reviewTargets"] == fixed


def test_uncovered_withdraw_outranks_the_fee_view(stub, cov_repo, out, monkeypatch):
    from audit_core.phases.p3_automated_triage import coverage_analysis as ca

    stub.answers = {"value": _value}
    fixed = _targets()
    monkeypatch.setattr(ca, "prioritise_review_targets", lambda *a, **k: [dict(t) for t in fixed])
    res = ca.run_coverage_analysis(cov_repo, {}, {}, output_dir=out, skip_tools=True)
    targets = res["reviewTargets"]
    assert [t["file"] for t in targets] == ["src/Core.sol", "src/FeeMath.sol"]
    assert targets[0]["priority"] == "critical"
    assert targets[0]["jev"]["priority"]["heuristicValue"] == "high"
    assert targets[0]["jev"]["priority"]["function"] == "withdraw"
    assert targets[1]["priority"] == "high"
    assert res["summary"]["criticalTargets"] == 1
    assert len(stub.calls) == 2                          # one request per file
