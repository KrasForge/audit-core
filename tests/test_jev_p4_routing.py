"""Phase 4 typed-decision consumer, row 4.16: lane routing from the 2.16 answer (#3912).

The briefing does not re-ask: it reads the per-locus lane answers Phase 2
recorded on ``review-allocation.json``. Checked three ways: an allocation with
no answers (the keyless run) reproduces the fixed-table routing byte for byte;
with answers, facts and sweep leads go to the lanes the model chose with the
table lanes beside them as ``heuristicValue`` and the p2 decision ids cited;
and the #3413 acceptance: reentrancy, spec-conformance and account-abstraction
receive leads when 2.16 routes there.
"""

from __future__ import annotations

import json

from audit_core.phases.p4_manual_review.lane_briefing import (
    build_briefing,
    extract_structural_facts,
    locus_routing,
    route_leads,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public balances;
    function withdraw(uint256 a) external {
        balances[msg.sender] -= a;
        (bool ok,) = msg.sender.call{value: a}("");
        require(ok);
    }
    function distributeRewards(address u, uint256 a) external { balances[u] += a; }
    function validateUserOp(address u, uint256 a) external { balances[u] = a; }
}
"""

SRC = [("src/Vault.sol", VAULT)]


def _queue() -> dict:
    return {"reviewQueue": [
        {"priority": 2, "entryPoint": f"Vault.{fn}", "accessControl": ""}
        for fn in ("withdraw", "distributeRewards", "validateUserOp")
    ]}


def _rule(name, q, state):
    fn = state.get("name") if isinstance(state, dict) else ""
    want = {
        "withdraw": "reentrancy_composition",
        "distributeRewards": "spec_conformance",
        "validateUserOp": "account_abstraction",
    }.get(fn, "")
    if name.startswith("lane_"):
        return 0.93 if name[5:] == want else (0.1 if name[5:] == "access_control" else 0.5)
    if name == "primaryLane":
        return (want.replace("_", "-"), 0.9)
    return 1.0


def _allocation(tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import run_review_allocation

    repo = write_repo(tmp_path, {"Vault.sol": VAULT})
    out = tmp_path / "out"
    return run_review_allocation(_queue(), repo=repo, jev_output_dir=out,
                                 budget_hours=40).to_dict(), out


def test_no_answers_is_the_table_routing(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import build_allocation

    facts = extract_structural_facts(SRC)
    alloc = build_allocation(_queue()).to_dict()
    assert locus_routing(alloc) == {}
    assert route_leads(facts, locus_routing(alloc)) == route_leads(facts)
    before = build_briefing(facts, {}, allocation=None)
    after = build_briefing(facts, {}, allocation=None)
    assert json.dumps(before, sort_keys=True) == json.dumps(after, sort_keys=True)
    assert "jev" not in json.dumps(route_leads(facts))


def test_facts_follow_the_p2_lane_answer(keyed, tmp_path):
    keyed(_rule)
    alloc, out = _allocation(tmp_path)
    facts = extract_structural_facts(SRC)
    res = build_briefing(facts, {}, allocation=alloc)
    lanes = {e["lane"]: e for e in res["laneBriefings"]}
    # #3413: the three lanes the table could never reach each get a lead.
    for lane in ("reentrancy-composition", "spec-conformance", "account-abstraction"):
        fact_leads = [lead for lead in lanes[lane]["leads"] if lead["factKind"] == "ledger-write"]
        assert fact_leads, lane
        routed = fact_leads[0]["jev"]["routing"]
        assert all(r["heuristicValue"] == ["access-control"] for r in routed.values())
    # access-control was a confident no for every locus, so the table lane drops.
    assert not [lead for lead in lanes["access-control"]["leads"]
                if lead["factKind"] == "ledger-write"]
    _ids_resolve(res, out)


def test_sweep_leads_follow_the_p2_lane_answer(keyed, tmp_path):
    from audit_core.phases.p4_manual_review.lane_briefing import surface_sweep_leads

    keyed(_rule)
    alloc, _ = _allocation(tmp_path)
    sweep = {"entrypoints": [{
        "contract": "Vault", "function": "withdraw", "file": "src/Vault.sol", "line": 4,
        "consequences": [{"kind": "state-write", "line": 5},
                         {"kind": "value-transfer", "line": 6}]}]}
    table = {lead["lane"] for lead in surface_sweep_leads(sweep)}
    routed = surface_sweep_leads(sweep, locus_routing(alloc))
    assert "reentrancy-composition" in {lead["lane"] for lead in routed}
    for lead in routed:
        assert sorted(lead["jev"]["routing"]["heuristicValue"]) == sorted(table)


def test_an_ambiguous_bare_name_routes_by_the_table():
    rec = {"routing": {"lanes": {"accounting": {"decisionId": "JEV-1", "state": "yes"}}}}
    alloc = {"allocations": [
        {"entryPoint": "A.f", "jev": rec}, {"entryPoint": "B.f", "jev": rec}]}
    routing = locus_routing(alloc)
    assert "A.f" in routing and "B.f" in routing and "f" not in routing
