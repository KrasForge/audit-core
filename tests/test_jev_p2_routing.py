"""Phase 2 typed-decision consumers, rows 2.16 to 2.30 (#3714).

Each consumer is checked three ways: with no key the transport is never called
and the artifact is what the keyword path produced; with a stubbed transport
the documented effect appears and every model-fed field carries a decision id
that resolves in ``jev-decisions.json``; and the issue's own acceptance
bullets. No test validates a stage by an expected finding appearing.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev, jev_questions
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, _state_text

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

# ── 2.16 / 2.17 review allocation (#3802, #3810) ──────────────────────────

VAULT = """\
pragma solidity ^0.8.0;
interface IOracle { function price() external view returns (uint256); }
contract Vault {
    mapping(address => uint256) public balances;
    address public oracle;
    function withdraw(uint256 a) external {
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
        balances[msg.sender] -= a;
    }
    function deposit() external payable { balances[msg.sender] += msg.value; }
    function quote() external view returns (uint256) { return IOracle(oracle).price(); }
    function validateUserOp(bytes calldata op) external returns (uint256) { return op.length; }
    function distributeRewards() external { balances[address(this)] = 0; }
}
"""


def _repo(tmp_path: Path, name: str = "Vault.sol", text: str = VAULT) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / name).write_text(text)
    return repo


def _queue() -> dict:
    return {"reviewQueue": [
        {"priority": 2, "entryPoint": "Vault.withdraw", "accessControl": ""},
        {"priority": 2, "entryPoint": "Vault.deposit", "accessControl": ""},
        {"priority": 2, "entryPoint": "Vault.quote", "accessControl": ""},
        {"priority": 2, "entryPoint": "Vault.validateUserOp", "accessControl": ""},
        {"priority": 2, "entryPoint": "Vault.distributeRewards", "accessControl": ""},
    ]}


def test_allocation_keyless_is_the_keyword_allocation(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        build_allocation,
        run_review_allocation,
    )

    repo = _repo(tmp_path)
    before = build_allocation(_queue()).to_dict()
    after = run_review_allocation(_queue(), repo=repo, jev_output_dir=tmp_path / "out").to_dict()
    assert after == before
    assert "jev" not in json.dumps(after)
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def _routing_rule(name, q, state):
    s = _state_text(state)
    fn = state.get("name") if isinstance(state, dict) else ""
    want = {
        "withdraw": {"reentrancy_composition", "accounting"},
        "quote": {"oracle_pricing"},
        "validateUserOp": {"account_abstraction"},
        "distributeRewards": {"spec_conformance", "accounting"},
        "deposit": {"accounting"},
    }.get(fn, set())
    if name.startswith("lane_"):
        return 0.92 if name[5:] in want else 0.08
    if name == "primaryLane":
        first = sorted(want)[0].replace("_", "-") if want else "business-logic"
        return (first, 0.9)
    if name == "risk":
        return {"withdraw": 4.0, "quote": 3.0, "deposit": 2.0}.get(fn, 1.0)
    if name == "hours":
        return 1.0
    assert s  # every question is asked about a non-empty state
    return None


def test_allocation_routes_each_surface_lane_and_records_ids(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import run_review_allocation

    fake = keyed(_routing_rule)
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    res = run_review_allocation(_queue(), repo=repo, jev_output_dir=out,
                                budget_hours=40).to_dict()
    assert len(fake.calls) == 5  # one request per locus, every question in it
    lanes = {a["entryPoint"]: a["lanes"] for a in res["allocations"]}
    # #3413: the three lanes the table could never reach each receive a locus.
    assert "reentrancy-composition" in lanes["Vault.withdraw"]
    assert "account-abstraction" in lanes["Vault.validateUserOp"]
    assert "spec-conformance" in lanes["Vault.distributeRewards"]
    cov = {c["lane"]: c["loci"] for c in res["laneCoverage"]}
    assert cov["reentrancy-composition"] and cov["account-abstraction"] and cov["spec-conformance"]
    for a in res["allocations"]:
        routing = a["jev"]["routing"]
        assert "heuristicValue" in routing
        for lane in a["lanes"]:
            if lane in routing["lanes"] and routing["lanes"][lane]["state"] == "yes":
                assert routing["lanes"][lane]["decisionId"].startswith("JEV-")
    _ids_resolve(res, out)


def test_allocation_scores_give_distinct_funded_risk_levels(keyed, tmp_path):
    """#3570: with the Scores, funded loci carry at least three risk levels."""
    from audit_core.phases.p2_threat_modeling.review_allocation import run_review_allocation

    keyed(_routing_rule)
    res = run_review_allocation(_queue(), repo=_repo(tmp_path),
                                jev_output_dir=tmp_path / "out").to_dict()
    funded = {a["risk"] for a in res["allocations"] if a["funded"]}
    assert len(funded) >= 3
    w = next(a for a in res["allocations"] if a["entryPoint"] == "Vault.withdraw")
    assert w["jev"]["risk"]["heuristicValue"] == 4  # the additive weight, kept beside
    assert "risk weight" not in res["coverageLimitation"]


def test_unsure_answers_keep_the_keyword_lanes(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        build_allocation,
        run_review_allocation,
    )

    keyed()  # every Noul at 0.5: unknown
    repo = _repo(tmp_path)
    keyword = {a["entryPoint"]: a["lanes"] for a in build_allocation(_queue()).to_dict()["allocations"]}
    res = run_review_allocation(_queue(), repo=repo, jev_output_dir=tmp_path / "o").to_dict()
    for a in res["allocations"]:
        assert set(keyword[a["entryPoint"]]) <= set(a["lanes"])


def test_lane_questions_cover_every_p4_lane():
    from audit_core.phases.p2_threat_modeling.review_allocation import P4_LANES

    assert tuple(jev_questions.LANE_QUESTIONS) == P4_LANES
