"""Rows 3.12 (#3804) and 3.13 (#3814): context and flow-spec FP with the code in state.

3.12 asks row 1.8's reach question about an access finding's function, and a
lock-coverage question about a reentrancy finding's function with the
``reentrancyLockScope`` rows in state; 3.13 asks whether a spec statement
accepts the reported behaviour. The stub decides each answer, so what is under
test is what reaches the state, where the verdict lands, and that the keyword
verdict is kept beside it.
"""

from __future__ import annotations

import copy
import json

from audit_core import jev_questions
from tests import test_jev_p3 as base

_reset = base._reset
keyless = base.keyless
stub = base.stub
repo = base.repo
out = base.out


def _row(**kw) -> dict:
    row = {"detector": "unprotected-function", "file": "src/Vault.sol", "line": 19,
           "severity": "Medium", "reason": "high/medium finding", "confidence": 0.5,
           "category": "", "correlationGroup": "", "llmReasoning": "", "tool": "slither"}
    row.update(kw)
    return row


def _fp(triage, *, repo=None, out=None, threat=None):
    from audit_core.phases.p3_automated_triage.fp_classification import run_fp_classification

    return run_fp_classification(copy.deepcopy(triage), {}, {}, threat_model=threat or {},
                                 output_dir=out, repo=repo).to_dict()


def _write_sa(out, lock_scope: dict | None = None) -> None:
    (out / "static-analysis.json").write_text(json.dumps({
        "runs": [{"tool": "slither", "findings": [
            {"detector": "integer-overflow", "file": "src/Vault.sol", "line": 9,
             "description": "overflow in vault deposit balance"}]}],
        "reentrancyLockScope": lock_scope or {}}))


FLOW = {"flowSpecs": [{"flow": "deposit", "edgeCases": [
    "deposit overflow vault balance wraps around"], "preconditions": []}]}
OVERFLOW = _row(detector="integer-overflow", line=9, severity="Low",
                reason="overflow vault balance deposit")


def test_fp_keyless_is_unchanged(keyless, repo, out):
    _write_sa(out)
    triage = {"suspicious": [_row(), OVERFLOW, _row(detector="reentrancy-no-eth", line=14)]}
    assert _fp(triage, repo=repo, out=out, threat=FLOW) == _fp(triage, threat=FLOW)


def test_access_row_guarded_by_the_reach_answer(stub, repo, out):
    from audit_core.phases.p3_automated_triage import jev_p3

    stub.answers = {"access": 0.1}
    t = _fp({"suspicious": [_row()]}, repo=repo, out=out)
    d = t["dismissed"][0]
    assert d["dismissalReason"] == jev_p3.ACCESS_FP_REASON
    assert d["jev"]["contextFp"]["heuristicValue"] == "" and d["jev"]["contextFp"]["applied"]
    assert jev_questions.LLM_REASONING_RE.search(d["llmReasoning"])
    state, questions, _ = stub.calls[0]
    assert "setOwner" in state["function"] and "access" in questions
    assert questions["access"]["instructions"] == jev_questions.UNPRIVILEGED_REACH.instructions
    base._fresh(stub, out)
    stub.answers = {"access": 0.9}
    t = _fp({"suspicious": [_row()]}, repo=repo, out=out)
    assert not t["dismissed"]


def test_reentrancy_lock_scope_reaches_the_state(stub, repo, out):
    from audit_core.phases.p3_automated_triage import jev_p3

    def covered(name, state, q):
        return 0.95 if "Vault.withdraw" in state["reentrancyLockScope"].get("guarded", []) else 0.05

    stub.answers = {"reentrancy": covered}
    row = _row(detector="reentrancy-no-eth", line=14)
    _write_sa(out, {"lockType": "transient", "guarded": ["Vault.withdraw"]})
    t = _fp({"suspicious": [row]}, repo=repo, out=out)
    assert t["dismissed"][0]["dismissalReason"] == jev_p3.LOCK_FP_REASON
    base._fresh(stub, out)
    _write_sa(out, {"lockType": "transient", "guarded": ["Other.withdraw"]})
    t = _fp({"suspicious": [row]}, repo=repo, out=out)
    assert not t["dismissed"]
    assert t["suspicious"][0]["jev"]["contextFp"]["applied"] is False


def test_confirmed_lead_demoted_only_on_the_answer(stub, repo, out):
    stub.answers = {"access": 0.1}
    t = _fp({"confirmedLeads": [_row()]}, repo=repo, out=out)
    assert not t["confirmedLeads"] and t["dismissed"]


def test_flow_spec_overflow_no_longer_dismissed(stub, repo, out):
    _write_sa(out)
    keyword = _fp({"suspicious": [OVERFLOW]}, threat=FLOW)
    assert keyword["dismissed"]                       # the #1850 shape, keyword path
    stub.answers = {"spec": 0.1}
    t = _fp({"suspicious": [OVERFLOW]}, repo=repo, out=out, threat=FLOW)
    assert not t["dismissed"]
    rec = t["suspicious"][0]["jev"]["flowSpec"]
    assert rec["heuristicValue"].startswith("Finding matches documented edge case")
    state, _q, _m = stub.calls[-1]
    assert state["findings"][0]["description"] == "overflow in vault deposit balance"
    assert "specStatements" in state


def test_flow_spec_yes_dismisses(stub, repo, out):
    _write_sa(out)
    stub.answers = {"spec": 0.95}
    t = _fp({"suspicious": [_row(detector="weird", line=9)]}, repo=repo, out=out, threat=FLOW)
    assert t["dismissed"][0]["jev"]["flowSpec"]["statement"] == "sp0"
