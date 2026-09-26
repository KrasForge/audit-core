"""Phase 6 Jev consumers: 6.1-6.11 and 6.14. (#3718)

Every consumer is tested both ways: with TYPESAFE_API_KEY unset (the suite's
default, see conftest) the artefact is exactly what the heuristics wrote, with
no `jev` key anywhere; with a stub transport the answer fills its field beside
the heuristic value and a decision id that resolves in jev-decisions.json.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.models import ExploitCandidate

# ── shared fixtures ─────────────────────────────────────────────────────────

_SOL = """// SPDX-License-Identifier: MIT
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


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(_SOL)
    return repo


def _line(name: str) -> int:
    for i, text in enumerate(_SOL.splitlines(), 1):
        if f"function {name}" in text:
            return i
    raise AssertionError(name)


FINDINGS = {"findings": [
    {"id": "F-001", "title": "The setter lets anyone change the fee",
     "file": "src/Vault.sol", "line": _line("setFee"), "severity": "high"},
    {"id": "F-002", "title": "Owner can sweep the vault balance",
     "file": "src/Vault.sol", "line": _line("sweep"), "severity": "medium"},
]}
ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "trusted"},
    {"name": "user", "trustLevel": "untrusted"},
]}
SCOPE = {"target": {"framework": "foundry"}}
SURFACE = {"dependencies": [{"name": "Aave V3", "type": "lending"}]}


def _decisions(root: Path) -> dict[str, dict]:
    return {r["id"]: r for r in jev.load_decisions(root)}


def _no_jev_keys(obj) -> bool:
    text = json.dumps(obj)
    return '"jev"' not in text and "JEV-" not in text


def _prep_answer(name, q, state):
    """A stub reading the function body in the state, like the model would."""
    body = state.get("function", "") if isinstance(state, dict) else ""
    guarded = "onlyOwner" in body
    return {
        "classification": "privilege-escalation" if not guarded else "theft",
        "actor": "owner" if guarded else "anyone",
        "privilege": "trusted" if guarded else "untrusted",
        "pocWorth": 1 if guarded else 4,
        "flashLoan": 0.1,
    }.get(name)


def _run_prep(tmp_path: Path, scope: dict | None = None):
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    repo = _repo(tmp_path)
    out = tmp_path / "audit-output" / "p6_exploit_development"
    return run_automated_exploit_prep(
        repo, FINDINGS, {}, ACTORS, {}, scope or SCOPE, SURFACE, output_dir=out,
    ), tmp_path / "audit-output"


# ── 6.1 / 6.2 / 6.3 / 6.4: exploit prep ────────────────────────────────────


def test_prep_no_key_is_unchanged(tmp_path):
    prep, root = _run_prep(tmp_path)
    d = prep.to_dict()
    assert _no_jev_keys(d)
    assert not (root / jev.DECISIONS_FILE).exists()
    first = d["candidates"][0]
    # The keyword guess: "set" maps to misconfiguration, as it always has.
    assert first["suggestedClassification"] == "misconfiguration"
    assert [c["sourceId"] for c in d["candidates"]] == ["F-001", "F-002"]


def test_prep_model_classification_actor_and_privilege(tmp_path):
    no_key, _ = _run_prep(tmp_path / "a")
    with jev.override_transport(StubTransport(_prep_answer)):
        prep, root = _run_prep(tmp_path / "b")
    by_src = {c.sourceId: c for c in prep.candidates}
    setter, sweep = by_src["F-001"], by_src["F-002"]

    # 6.1: not misconfiguration on the keyword "set" alone; the guess is kept.
    assert setter.suggestedClassification == "privilege-escalation"
    assert setter.jev["suggestedClassification"]["heuristicValue"] == "misconfiguration"
    # 6.2: an unguarded setter is anyone / untrusted, the onlyOwner one owner.
    assert setter.requiredActor == "anyone" and setter.privilegeFlag == "untrusted"
    assert sweep.requiredActor == "owner" and sweep.privilegeFlag == "trusted"
    assert "heuristicValue" in setter.jev["requiredActor"]
    assert prep.privilegePreScreen.trustedActorCandidates == 1
    assert prep.privilegePreScreen.untrustedActorCandidates == 1

    records = _decisions(root)
    for cand in prep.candidates:
        for key in ("suggestedClassification", "requiredActor", "privilegeFlag", "order"):
            did = cand.jev[key]["jevDecisionId"]
            assert did in records, key
    # 6.3: the set and the ids are identical; only the order may differ.
    assert {(c.id, c.sourceId) for c in prep.candidates} == \
        {(c.id, c.sourceId) for c in no_key.candidates}
    assert prep.candidates[0].sourceId == "F-001"  # scored "very likely"
    assert jev.validation_issues(root) == []


def test_low_confidence_classification_keeps_the_guess_and_records_unknown(tmp_path):
    def low(name, q, state):
        if name == "classification":
            return {"type": "choice", "choice": "theft", "confidence": 0.3,
                    "probabilities": {"theft": 0.3}}
        return None

    with jev.override_transport(StubTransport(low)):
        prep, _ = _run_prep(tmp_path)
    setter = next(c for c in prep.candidates if c.sourceId == "F-001")
    assert setter.suggestedClassification == "misconfiguration"
    assert setter.jev["suggestedClassification"]["value"] == "unknown"


def test_auditor_named_actor_is_never_replaced():
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        apply_actor_answers,
    )

    stub = StubTransport(lambda n, q, s: "anyone")
    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {"a": jev.Choice("?", ["anyone", "owner"])})
    cand = ExploitCandidate(id="C", requiredActor="admin")
    apply_actor_answers(cand, res.get("a"), None, auditor_set=True)
    assert cand.requiredActor == "admin" and "requiredActor" not in cand.jev


def test_order_keeps_unscored_slots_and_passing_first():
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        order_by_poc_worthiness,
    )

    stub = StubTransport(lambda n, q, s: {"lo": 0, "hi": 4}[n])
    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {
            "lo": jev.Score("?", ["a", "b", "c", "d", "e"]),
            "hi": jev.Score("?", ["a", "b", "c", "d", "e"])})
    cands = [ExploitCandidate(id=i) for i in ("A", "B", "C")]
    scores = {"A": res.get("lo"), "C": res.get("hi")}
    assert [c.id for c in order_by_poc_worthiness(cands, scores)] == ["C", "B", "A"]
    cands = [ExploitCandidate(id=i) for i in ("A", "B", "C")]
    ordered = order_by_poc_worthiness(cands, scores, passing={"A"})
    assert [c.id for c in ordered] == ["A", "B", "C"]


def test_flash_loan_operator_false_vetoes_the_model(tmp_path):
    scope = {**SCOPE, "economics": {"flashLoanAvailable": False}}
    with jev.override_transport(StubTransport(lambda n, q, s: 0.99 if n == "flashLoan" else None)):
        prep, _ = _run_prep(tmp_path, scope)
    for cand in prep.candidates:
        assert "economicsTemplate.flashLoanAvailable" not in cand.jev


def test_flash_loan_model_fills_with_heuristic_kept(tmp_path):
    with jev.override_transport(StubTransport(_prep_answer)):
        prep, root = _run_prep(tmp_path)
    cand = prep.candidates[0]
    # The Aave dependency made the substring test say True; the model said no.
    rec = cand.jev["economicsTemplate.flashLoanAvailable"]
    assert rec["heuristicValue"] is True and cand.economicsTemplate.flashLoanAvailable is False
    assert rec["jevDecisionId"] in _decisions(root)
