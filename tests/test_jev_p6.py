"""Phase 6 typed-decision consumers (#3718, children #3797 to #3872).

Every test pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called
and by comparing the artefact to the keyless one; (b) with a stub transport the
documented effect appears, and only that effect; (c) the issue's own
acceptance bullets. No test validates a stage by an expected finding
appearing: the stub decides every answer, so what is under test is where the
answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from audit_core import jev
from audit_core.phases.p6_exploit_development import jev_p6
from tests.jev_p2_stub import (  # noqa: F401 - fixtures are used by name
    _clean,
    keyed,
    keyless,
)

# ── fixtures ───────────────────────────────────────────────────────────────

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint256 public fee;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setFee(uint256 f) external {
        fee = f;
    }

    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }
}
"""

FINDINGS = {"findings": [
    {"id": "F-001", "title": "The setter lets anyone change the fee",
     "description": "setFee has no access control, so anyone can set the fee",
     "severity": "high", "file": "src/Vault.sol", "line": 14},
    {"id": "F-002", "title": "Owner can sweep every balance",
     "description": "the owner can drain the vault through sweep",
     "severity": "medium", "file": "src/Vault.sol", "line": 18},
]}

ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "trusted"},
    {"name": "user", "trustLevel": "untrusted"},
]}

SCOPE = {"target": {"network": "ethereum"}}
SURFACE = {"dependencies": [{"name": "aave-v3-core", "type": "library"}]}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    return repo


def _out(tmp_path: Path) -> Path:
    out = tmp_path / "audit" / "p6_exploit_development"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _decisions(tmp_path: Path) -> dict[str, dict]:
    data = jev.load_decisions(tmp_path / "audit")
    return {d["id"]: d for d in data["decisions"]}


def _strip_model(obj):
    """*obj* without any ``jev`` key: what a keyless run would have written."""
    if isinstance(obj, dict):
        return {k: _strip_model(v) for k, v in obj.items() if k != "jev"}
    if isinstance(obj, list):
        return [_strip_model(v) for v in obj]
    return obj


def _keys(obj) -> set[str]:
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(k)
            out |= _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= _keys(v)
    return out


# ── 6A: 6.1 class, 6.2 actor + privilege, 6.3 order, 6.4 flash loan ────────


def _prep(tmp_path, scope=None):
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    return run_automated_exploit_prep(
        _repo(tmp_path), copy.deepcopy(FINDINGS), {}, ACTORS, {},
        scope or SCOPE, SURFACE, output_dir=_out(tmp_path))


def _prep_rule(name, q, state):
    body = state.get("function", "") if isinstance(state, dict) else ""
    if name == "suggestedClassification":
        return ("privilege-escalation", 0.9) if "setFee" in body else ("trust-violation", 0.9)
    if name == "requiredActor":
        return ("owner", 0.9) if "onlyOwner" in body else ("anyone", 0.9)
    if name == "privilegeFlag":
        return ("trusted", 0.9) if "onlyOwner" in body else ("untrusted", 0.9)
    if name == "pocWorthiness":
        return 1.0 if "onlyOwner" in body else 4.0
    if name == "flashLoanAvailable":
        return 0.1
    return None


def test_prep_keyless_is_byte_identical(keyless, tmp_path):
    a = _prep(tmp_path).to_dict()
    assert "jev" not in _keys(a)
    assert not (tmp_path / "audit" / "jev-decisions.json").exists()
    # A second keyless run writes the same bytes.
    b = _prep(tmp_path).to_dict()
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_setter_finding_is_not_misconfiguration_on_the_word_set(keyed, tmp_path):
    keyed(_prep_rule)
    prep = _prep(tmp_path)
    by_src = {c.sourceId: c for c in prep.candidates}
    setter = by_src["F-001"]
    # The keyword table reads "set" as misconfiguration; the answer replaces it
    # and the guess stays beside it.
    rec = setter.jev["suggestedClassification"]
    assert setter.suggestedClassification == "privilege-escalation"
    assert rec["heuristicValue"] == "misconfiguration"
    recs = _decisions(tmp_path)
    for cand in prep.candidates:
        did = cand.jev["suggestedClassification"]["decisionId"]
        assert recs[did]["consumer"] == (
            f"p6_exploit_development/exploit-prep.json#candidates[{cand.id}]"
            ".suggestedClassification")


def test_actor_and_privilege_from_the_function_guard(keyed, tmp_path):
    keyed(_prep_rule)
    by_src = {c.sourceId: c for c in _prep(tmp_path).candidates}
    open_fn, owner_fn = by_src["F-001"], by_src["F-002"]
    assert open_fn.requiredActor == "anyone"
    assert open_fn.privilegeFlag == "untrusted"
    assert owner_fn.requiredActor == "owner"
    # The owner actor's trust came from actors.json, which the model never
    # replaces; it agrees here.
    assert owner_fn.privilegeFlag == "trusted"
    for c in (open_fn, owner_fn):
        assert "heuristicValue" in c.jev["requiredActor"]
        assert c.jev["requiredActor"]["decisionId"].startswith("JEV-")


def test_low_confidence_class_is_recorded_and_changes_nothing(keyed, tmp_path):
    keyed(lambda n, q, s: ("theft", 0.4) if n == "suggestedClassification" else None)
    prep = _prep(tmp_path)
    setter = next(c for c in prep.candidates if c.sourceId == "F-001")
    assert setter.suggestedClassification == "misconfiguration"
    assert setter.jev["suggestedClassification"]["answer"] == "theft"


def test_order_changes_but_the_set_and_ids_do_not(keyless, tmp_path, monkeypatch):
    off = _prep(tmp_path)
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    from tests.jev_p2_stub import Fake

    jev.set_transport(Fake(_prep_rule))
    on = _prep(tmp_path)
    assert sorted(c.id for c in on.candidates) == sorted(c.id for c in off.candidates)
    assert {c.id: c.title for c in on.candidates} == {c.id: c.title for c in off.candidates}
    # The open setter (Score 4) now leads the owner sweep (Score 1).
    assert [c.sourceId for c in on.candidates] == ["F-001", "F-002"]
    assert all("pocWorthiness" in c.jev for c in on.candidates)


def test_passing_poc_is_never_ordered_below_by_score(keyed, tmp_path):
    keyed(_prep_rule)
    out = _out(tmp_path)
    # A prior 6B run proved the owner sweep (CAND-002 in ingestion order).
    (out / "exploit-validation.json").write_text(json.dumps(
        {"pocRuns": [{"candidateId": "CAND-002", "status": "passing"}]}))
    prep = _prep(tmp_path)
    assert prep.candidates[0].id == "CAND-002"


def test_flash_loan_answer_replaces_the_substring_guess(keyed, tmp_path):
    keyed(_prep_rule)
    prep = _prep(tmp_path)
    econ = prep.candidates[0].economicsTemplate
    # "aave" in a dependency name read as available; the model says no.
    assert econ.flashLoanAvailable is False
    assert econ.jev["flashLoanAvailable"]["heuristicValue"] is True
    assert econ.jev["flashLoanAvailable"]["decisionId"].startswith("JEV-")


def test_operator_false_vetoes_the_model(keyed, tmp_path):
    fake = keyed(lambda n, q, s: 0.99 if n == "flashLoanAvailable" else None)
    scope = {**SCOPE, "economics": {"flashLoanAvailable": False}}
    prep = _prep(tmp_path, scope)
    for c in prep.candidates:
        assert c.economicsTemplate.flashLoanAvailable is False
        rec = c.economicsTemplate.jev["flashLoanAvailable"]
        assert "decisionId" not in rec and rec["vetoedBy"] == "operator"
    assert not any("flashLoanAvailable" in q for _s, q in fake.calls)
