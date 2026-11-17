"""Phase 4 typed-decision consumers, rows 4.18 and 4.19: proposal tasks (#3916, #3917).

Checked three ways: with no key the transport is never called and the task
list is today's, byte for byte; with a stubbed transport the yield Score
replaces ``priority`` for the sort and the cap (``priority`` itself kept as
``heuristicValue``), a confident "not worth a pass" is cut first, and the
closed-vocabulary fields are pre-filled with decision ids that resolve; and
the never-clobber acceptance: an agent's value is never overwritten by a
pre-fill, on apply or on a re-run of prepare.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.finding_proposals import (
    apply_finding_proposals,
    prepare_finding_proposal_tasks,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) public shares;
    function deposit(uint256 a) external { shares[msg.sender] += a; }
    function redeem(uint256 s) external { shares[msg.sender] -= s; }
}
"""

PREP = {"synthesisLeads": [
    {"entryPoint": "Vault.deposit", "finalPriority": 5},
    {"entryPoint": "Vault.redeem", "finalPriority": 4},
]}
WORKSPACE = {"attackChecklist": [
    {"contract": "Vault", "objective": 3, "objectiveLabel": "Inflation attack", "relevant": True},
    {"contract": "Vault", "objective": 7, "objectiveLabel": "Rounding", "relevant": True},
]}
THREAT = {"riskClusters": [{"name": "share-inflation", "description": "first depositor"}]}


def _rule(name, q, state):
    task = state["task"]
    ident = (task["kind"], task["target"], task["objective"])
    if name == "yield":
        return {("checklist", "Vault", "Inflation attack"): 4.0,
                ("lead", "Vault.redeem", task["objective"]): 3.0}.get(ident, 1.0)
    if name == "worth":
        return 0.05 if task["target"] == "Vault.deposit" else 0.8
    if name == "severity":
        return 3.0
    if name == "kind":
        return ("finding", 0.9)
    if name == "riskCluster":
        return ("share-inflation", 0.9)
    if name == "attackObjective":
        return ("3", 0.85)
    if name == "lane":  # the shared 2.16 primary-lane Choice
        return ("accounting", 0.9)
    if name.startswith("needs"):
        return 0.9 if name == "needsPoc" else 0.1
    return None


def _prepare(tmp_path, sub="a"):
    repo = write_repo(tmp_path / sub, {"Vault.sol": VAULT})
    out = tmp_path / sub / "out" / "p4_manual_review"
    return prepare_finding_proposal_tasks(
        PREP, WORKSPACE, max_tasks=2, output_dir=out, repo=repo,
        threat_model=THREAT), out


def test_keyless_tasks_are_todays_tasks(keyless, tmp_path):
    before = prepare_finding_proposal_tasks(PREP, WORKSPACE, max_tasks=2)
    after, out = _prepare(tmp_path)
    assert json.dumps(after, sort_keys=True) == json.dumps(before, sort_keys=True)
    assert [t["taskId"] for t in after["tasks"]] == ["lead-0", "lead-1"]
    assert "jev" not in json.dumps(after)
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_score_replaces_priority_for_the_sort_and_the_cap(keyed, tmp_path):
    fake = keyed(_rule)
    res, out = _prepare(tmp_path)
    assert len(fake.calls) == 4  # every task is asked before the cap, once each
    kept = [t["taskId"] for t in res["tasks"]]
    # The priority-0 checklist cell with the high yield survives the cap; the
    # lead the model judged not worth a pass is cut first.
    assert kept == ["checklist-0", "lead-1"]
    for t in res["tasks"]:
        assert t["jev"]["priority"]["heuristicValue"] == t["priority"]
        assert "function" in json.dumps(t["jev"]["state"]) or t["kind"] == "checklist"
    _ids_resolve(res, out.parent)


def test_closed_vocabulary_fields_are_prefilled(keyed, tmp_path):
    keyed(_rule)
    res, _ = _prepare(tmp_path)
    pre = res["tasks"][0]["jev"]["prefill"]
    assert pre["kind"]["value"] == "finding"
    assert pre["lane"]["value"] == "accounting"
    assert pre["riskCluster"]["value"] == "share-inflation"
    assert pre["attackObjective"]["value"] == 3
    assert pre["severity"]["value"] == "High"
    assert pre["needsPoc"]["value"] is True and pre["needsFormal"]["value"] is False
    for v in pre.values():
        assert v["decisionId"].startswith("JEV-")
    # The generative fields are never pre-filled.
    assert not {"title", "description", "hypothesis"} & set(pre)


def test_an_agent_value_is_never_overwritten_by_a_prefill(keyed, tmp_path):
    keyed(_rule)
    _, out = _prepare(tmp_path)
    apply_finding_proposals([{
        "title": "first depositor inflation", "file": "src/Vault.sol", "line": 4,
        "description": "d", "severity": "Low", "lane": "business-logic",
        "needsPoc": False,
    }], output_dir=out)
    _prepare(tmp_path)  # a re-run of prepare
    f = json.loads((out / "findings.json").read_text())["findings"][0]
    assert (f["severity"], f["lane"], f["needsPoc"]) == ("low", "business-logic", False)
