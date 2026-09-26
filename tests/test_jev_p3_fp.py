"""Jev 3.12 / 3.13 in 3.2.3 FP classification (#3804, #3814): the no-key path
is unchanged; a stubbed answer decides, beside the keyword verdict."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p3_automated_triage.fp_classification import run_fp_classification

VAULT = """pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    function withdraw(uint256 amt) external {
        require(balances[msg.sender] >= amt);
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }

    function setOwner(address o) external {
        owner = o;
    }
}
"""


def _fp_run(tmp_path: Path, triage: dict, *, lock_scope=None, tm=None):
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "test").mkdir()
    (repo / "src" / "Vault.sol").write_text(VAULT)
    (repo / "test" / "Core.sol").write_text(VAULT)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    if lock_scope is not None:
        (out / "static-analysis.json").write_text(json.dumps(
            {"runs": [], "reentrancyLockScope": lock_scope}))
    return run_fp_classification(triage, {}, {}, threat_model=tm or {},
                                 output_dir=out, repo=repo)


def _lock_aware(name, q, state):
    """Covered only when the lock scope lists this very function."""
    if name == "lockCovers":
        guarded = (state.get("reentrancyLockScope") or {}).get("guarded") or []
        return 0.95 if any("Vault.withdraw" in g for g in guarded) else 0.05
    return None


REENT = {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 9,
         "severity": "Medium", "reason": "high/medium finding"}


def test_no_key_fp_classification_unchanged(tmp_path):
    t = _fp_run(tmp_path, {"suspicious": [dict(REENT)]},
                lock_scope={"guarded": ["Vault.withdraw"]})
    assert "jev" not in json.dumps(t.to_dict()).lower()
    assert t.suspicious


def test_lock_scope_covering_the_call_is_fp(tmp_path):
    with jev.override_transport(StubTransport(_lock_aware)):
        t = _fp_run(tmp_path, {"suspicious": [dict(REENT)]},
                    lock_scope={"lockType": "nonReentrant", "guarded": ["Vault.withdraw"]})
    assert not t.suspicious and t.dismissed
    d = t.dismissed[0]
    assert d.jevSignals["contextFp"]["kind"] == "reentrancy"
    assert d.heuristicValue["contextFp"] == ""
    assert jev.is_decision_id(d.jevSignals["contextFp"]["jevDecisionId"])
    root = tmp_path / "target-audit-output"
    assert d.jevSignals["contextFp"]["jevDecisionId"] in {
        r["id"] for r in jev.load_decisions(root)}


def test_lock_scoped_to_another_contract_is_not_fp(tmp_path):
    with jev.override_transport(StubTransport(_lock_aware)):
        t = _fp_run(tmp_path, {"suspicious": [dict(REENT)]},
                    lock_scope={"lockType": "nonReentrant", "guarded": ["Router.swap"]})
    assert t.suspicious and not t.dismissed
    sig = t.suspicious[0].jevSignals["contextFp"]
    assert sig["falsePositiveProbability"] == pytest.approx(0.05)


def test_access_finding_uses_the_shared_access_question(tmp_path):
    from audit_core.jev_questions import UNPRIVILEGED_REACH

    seen = []

    def fn(name, q, state):
        seen.append((name, q["instructions"]))
        return 0.9  # an arbitrary caller reaches the write: not guarded
    f = {"detector": "missing-auth-check", "file": "src/Vault.sol", "line": 15,
         "severity": "High", "reason": "high/medium finding onlyOwner"}
    with jev.override_transport(StubTransport(fn)):
        t = _fp_run(tmp_path, {"suspicious": [f]})
    assert ("unprivilegedReach", UNPRIVILEGED_REACH.instructions) in seen
    assert t.suspicious


def test_confirmed_lead_never_demoted_by_the_model_alone(tmp_path):
    with jev.override_transport(StubTransport(_lock_aware)):
        t = _fp_run(tmp_path, {"confirmedLeads": [dict(REENT)]},
                    lock_scope={"guarded": ["Vault.withdraw"]})
    assert t.confirmedLeads and not t.dismissed
    assert "contextFp" in t.confirmedLeads[0].jevSignals


def test_overflow_not_dismissed_by_token_overlap_when_model_disagrees(tmp_path):
    # #1850: three shared tokens dismissed a real overflow as a documented edge case.
    f = {"detector": "arithmetic-overflow", "file": "src/Vault.sol", "line": 11,
         "severity": "High",
         "reason": "balance subtraction overflow reverts withdrawal amount underflow"}
    tm = {"flowSpecs": [{"flow": "withdraw", "edgeCases": [
        "withdrawal amount larger than balance reverts via subtraction overflow"]}]}
    t0 = _fp_run(tmp_path / "a", {"suspicious": [dict(f)]}, tm=tm)
    assert t0.dismissed  # today
    with jev.override_transport(StubTransport(lambda n, q, s: 0.1 if n == "accepted" else None)):
        t = _fp_run(tmp_path / "b", {"suspicious": [dict(f)]}, tm=tm)
    assert t.suspicious and not t.dismissed
    s = t.suspicious[0]
    assert s.heuristicValue["flowSpec"].startswith("Finding matches documented")
    assert s.jevSignals["flowSpec"]["jevProbability"] == pytest.approx(0.1)


def test_flow_spec_dismissal_stands_when_model_agrees(tmp_path):
    f = {"detector": "arithmetic-overflow", "file": "src/Vault.sol", "line": 11,
         "severity": "High",
         "reason": "balance subtraction overflow reverts withdrawal amount underflow"}
    tm = {"flowSpecs": [{"flow": "withdraw", "edgeCases": [
        "withdrawal amount larger than balance reverts via subtraction overflow"]}]}
    with jev.override_transport(StubTransport(lambda n, q, s: 0.9 if n == "accepted" else None)):
        t = _fp_run(tmp_path, {"suspicious": [f]}, tm=tm)
    assert t.dismissed and t.dismissed[0].jevSignals["flowSpec"]


def test_test_path_not_redismissed_after_benign_veto(tmp_path):
    row = dict(REENT, file="test/Core.sol",
               jevSignals={"benign": {"jevDecisionId": "JEV-000000000000",
                                      "jevProbability": 0.1}})
    t = _fp_run(tmp_path, {"suspicious": [row]})
    assert t.suspicious and not t.dismissed
