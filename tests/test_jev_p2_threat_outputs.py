"""Rows 2.23 (#3844), 2.24 (#3848) and 2.25 (#3853) in threat outputs."""

from __future__ import annotations

import json

from audit_core.phases.p2_threat_modeling import threat_outputs as to
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

ENGINE = """\
pragma solidity ^0.8.0;
contract MochiEngine {
    address public cssr;
    address public governance;
    modifier onlyGov() { require(msg.sender == governance); _; }
    function changeCSSR(address c) external onlyGov { cssr = c; }
    function setName(string calldata) external onlyGov { }
}
"""

# The #3569 shape: `changeCSSR` swaps the whole price feed and no keyword sees it.
ACTORS = {"actors": [{"name": "governance", "powers": ["changeCSSR", "setName"],
                      "instant": True}]}


def _flag_rule(name, q, state):
    if state.get("name") == "changeCSSR":
        return {"canSteal": 0.88, "canFreeze": 0.5, "canBrick": 0.1}.get(name)
    return 0.05 if name in ("canSteal", "canFreeze", "canBrick") else None


def _run(repo, out, **kw):
    return to.run_threat_outputs(repo, ACTORS, {}, output_dir=out, **kw).to_dict()


# ── 2.23 privilege danger flags (#3844) ───────────────────────────────────


def test_privilege_flags_keyless_unchanged(keyless, tmp_path):
    repo = write_repo(tmp_path, {"Engine.sol": ENGINE})
    res = _run(repo, tmp_path / "o" / "p2_threat_modeling")
    assert [e["canSteal"] for e in res["privilegeMatrix"]] == [
        e.canSteal for e in to._build_privilege_matrix(ACTORS)]
    assert "jev" not in json.dumps(res)


def test_feed_swap_scores_cansteal_and_carries_ids(keyed, tmp_path):
    keyed(_flag_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    res = _run(write_repo(tmp_path, {"Engine.sol": ENGINE}), out)
    cssr = next(e for e in res["privilegeMatrix"] if e["function"] == "changeCSSR")
    assert cssr["canSteal"] is True
    assert cssr["jev"]["canSteal"]["heuristicValue"] is True  # the #3569 keyword
    assert cssr["jev"]["canFreeze"]["state"] == "unknown"
    assert cssr["canFreeze"] is False  # unsure keeps the keyword flag
    other = next(e for e in res["privilegeMatrix"] if e["function"] == "setName")
    assert other["canSteal"] is False and other["jev"]["canSteal"]["decisionId"]
    # The escalation hypotheses read the flags as they always did.
    assert any("changeCSSR" in h["hypothesis"] for h in res["hypotheses"])
    _ids_resolve(res, out.parent)


# ── 2.24 hypothesis applicability (#3848) ─────────────────────────────────

TM_3313 = {"riskClusters": [
    {"name": "governance-takeover", "risks": ["seize governance"]},
    {"name": "bridge-replay", "risks": ["replay a bridge message"]},
]}


def _app_rule(name, q, state):
    if name.startswith("app_"):
        return 0.1 if "governance" in q["instructions"] else 0.9
    return None


def test_hypotheses_keyless_have_no_applicability(keyless, tmp_path):
    res = to.run_threat_outputs(write_repo(tmp_path, {"Engine.sol": ENGINE}), {}, TM_3313,
                                output_dir=tmp_path / "o" / "p2_threat_modeling").to_dict()
    assert res["hypotheses"] and "jev" not in json.dumps(res["hypotheses"])
    assert res["hypotheses"][0]["riskCluster"] == "governance-takeover"


def test_governance_hypotheses_rank_below_bridge_ones(keyed, tmp_path):
    keyed(_app_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    res = to.run_threat_outputs(write_repo(tmp_path, {"Engine.sol": ENGINE}), {}, TM_3313,
                                output_dir=out).to_dict()
    clusters = [h["riskCluster"] for h in res["hypotheses"]]
    assert clusters.index("bridge-replay") < clusters.index("governance-takeover")
    assert len(res["hypotheses"]) == 2  # none removed
    assert all("applicability" in h["jev"] for h in res["hypotheses"])
    _ids_resolve(res, out.parent)


# ── 2.25 lead evidences a violated assumption (#3853) ─────────────────────

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    function settle(uint256 at) external {
        require(block.timestamp > at);
    }
}
"""

TM_2501 = {"environmentAssumptions": [
    {"assumption": "Settlement happens only after the agreed delay",
     "enforcedInCode": False, "breakageConsequence": "funds released early"},
]}
TRIAGE = {"confirmedLeads": [
    {"detector": "timestamp", "reason": "comparison", "file": "src/Vault.sol", "line": 4},
]}


def test_violations_keyless_unchanged(keyless, tmp_path):
    assert to.ask_assumption_violations(TM_2501, TRIAGE, tmp_path, tmp_path) == {}
    assert to.find_violated_environment_assumptions(TM_2501, TRIAGE) == []


def test_join_is_non_empty_when_the_model_reads_the_violation(keyed, tmp_path):
    keyed(lambda n, q, s: 0.9 if n.startswith("a_") else None)
    repo = write_repo(tmp_path, {"Vault.sol": VAULT})
    answers = to.ask_assumption_violations(TM_2501, TRIAGE, repo, tmp_path)
    res = to.find_violated_environment_assumptions(TM_2501, TRIAGE, pair_answers=answers)
    assert len(res) == 1
    hit = res[0]["matchingFindings"][0]
    assert hit["jev"]["violation"]["heuristicValue"] is False  # the token grade missed it
    assert "status" not in hit and "bucket" not in hit
    _ids_resolve({"r": res}, tmp_path)
