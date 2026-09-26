"""Phase-2 Jev consumers in threat tooling: 2.7 to 2.11 (#3714)."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from tests.test_jev_p2 import _decisions, _no_jev_keys, _p2, _validate_clean

_VAULT = """pragma solidity ^0.8.0;
contract Vault {
    function deposit(uint256 a) external returns (uint256) { return a * 2; }
    function totalAssets() external view returns (uint256) { return 1; }
}
"""
_GUARDED_VAULT = _VAULT.replace(
    "return a * 2;", "return a * (1 + 10 ** _decimalsOffset()) / 1;")

_TM = {"trustBoundaries": [
    {"name": "Keeper to protocol automation", "crossingData": "Keeper moves value and state",
     "validation": "Actor: keeper", "riskLevel": "high"},
    {"name": "Lens to protocol state", "crossingData": "read-only view of state value data",
     "validation": "Actor: viewer", "riskLevel": "low"},
]}
_ACTORS = {"actors": [
    {"name": "keeper", "powers": ["deposit (src/Vault.sol)"]},
    {"name": "viewer", "powers": ["totalAssets (src/Vault.sol)"]},
]}


def _repo(tmp_path: Path, body: str = _VAULT) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(body)
    return repo


def _run(tmp_path, repo, fp):
    from audit_core.phases.p2_threat_modeling.threat_tooling import run_threat_tooling

    return run_threat_tooling(repo, {}, dict(_TM), output_dir=_p2(tmp_path), skip_tools=True,
                              fingerprint=fp, actors=_ACTORS).to_dict()


def _answer(protocol="vault"):
    def fn(name, q, state):
        text = json.dumps(state)
        if name == "tampering":
            return 0.05 if "totalAssets" in text and "deposit" not in text else 0.9
        if name in ("spoofing", "repudiation", "information-disclosure",
                    "denial-of-service", "elevation-of-privilege"):
            return 0.2
        if name == "protocolType":
            return {"type": "choice", "choice": protocol, "confidence": 0.9,
                    "probabilities": {protocol: 0.9}}
        if q["type"] == "noul" and name not in ("mitigated", "flashLoanable"):
            return 0.1  # the 1.2 category buckets
        if name == "feasibility":
            if "inflation" in str(state.get("leaf", "")).lower():
                return 0 if "_decimalsOffset" in text else 2
            return 1
        if name == "mitigated":
            return 0.1
        if name == "flashLoanable":
            return 0.9
        if name == "testStrategy":
            return "fuzz"
        if name == "profitability":
            return "profitable"
        if name == "weakestActor":
            return "anonymous-eoa"
        return None
    return fn


def test_threat_tooling_no_key_is_the_heuristic_run(tmp_path):
    out = _run(tmp_path, _repo(tmp_path), {"category": "governance"})
    _no_jev_keys(out)
    assert {t["id"] for t in out["attackTrees"]} >= {"governance-takeover"}
    assert any(c["name"] == "Lens to protocol state: tampering" for c in out["riskClusters"])


def test_stride_read_only_boundary_is_not_tampered(tmp_path):
    with jev.override_transport(StubTransport(_answer())):
        out = _run(tmp_path, _repo(tmp_path), {"category": "vault"})
    names = {c["name"]: c for c in out["riskClusters"]}
    assert "Lens to protocol state: tampering" not in names
    kept = names["Keeper to protocol automation: tampering"]
    assert kept["jev"]["stride"]["jevDecisionId"] in _decisions(tmp_path)
    cells = out["jevSuppressed"]["strideCells"]
    assert {"boundary": "Lens to protocol state", "element": "tampering"}.items() <= next(
        c for c in cells if c["element"] == "tampering").items()
    _validate_clean(tmp_path, out)


def test_shared_protocol_type_drops_the_keyword_governance_tree(tmp_path):
    with jev.override_transport(StubTransport(_answer("bridge"))):
        out = _run(tmp_path, _repo(tmp_path), {"category": "governance"})
    ids = {t["id"] for t in out["attackTrees"]}
    assert "governance-takeover" not in ids and "bridge-exploit" in ids
    bridge = next(t for t in out["attackTrees"] if t["id"] == "bridge-exploit")
    assert bridge["root"]["jev"]["protocolType"]["heuristicValue"] is False
    dropped = out["jevSuppressed"]["attackTrees"]
    assert dropped[0]["protocolType"] == "governance"
    assert dropped[0]["jevDecisionId"] in _decisions(tmp_path)


def _inflation(out):
    tree = next(t for t in out["attackTrees"] if t["id"] == "vault-exploit")
    return next(c for c in tree["root"]["children"] if "inflation" in c["goal"])


def test_leaf_feasibility_is_lower_behind_a_virtual_shares_guard(tmp_path):
    with jev.override_transport(StubTransport(_answer())):
        open_ = _inflation(_run(tmp_path / "a", _repo(tmp_path / "a"), {"category": "vault"}))
        guarded = _inflation(_run(tmp_path / "b", _repo(tmp_path / "b", _GUARDED_VAULT),
                                  {"category": "vault"}))
    assert open_["feasibility"] == "high" and guarded["feasibility"] == "low"
    assert guarded["jev"]["feasibility"]["heuristicValue"] == "high"
    assert guarded["jev"]["feasibility"]["jevDecisionId"] in _decisions(tmp_path / "b")


def test_leaf_mitigation_and_hypothesis_tags_come_from_the_answer(tmp_path):
    with jev.override_transport(StubTransport(_answer())):
        out = _run(tmp_path, _repo(tmp_path), {"category": "vault"})
    leaf = _inflation(out)
    assert leaf["mitigated"] is False and leaf["jev"]["mitigated"]["heuristicValue"] is False
    hyp = next(h for h in out["hypotheses"] if "inflation" in h["hypothesis"])
    assert hyp["testStrategy"] == "fuzz" and hyp["profitability"] == "profitable"
    ids = _decisions(tmp_path)
    assert hyp["jev"]["flashLoanable"]["jevDecisionId"] in ids
    assert hyp["jev"]["testStrategy"]["heuristicValue"] == "fuzz"
    _validate_clean(tmp_path, out)


def test_apply_leaf_answers_does_not_mitigate_a_guard_only_named_in_text():
    from audit_core.models import AttackTreeNode
    from audit_core.phases.p2_threat_modeling.threat_tooling import (
        apply_leaf_answers,
        leaf_questions,
    )

    leaf = AttackTreeNode(goal="Reentrancy drain", type="LEAF", feasibility="high",
                          mitigated=True, mitigatedBy="Guarded boundary")
    stub = StubTransport(lambda n, q, s: 0.1 if n == "mitigated" else None)
    with jev.override_transport(stub):
        res = jev.session(None).ask({"leaf": leaf.goal}, leaf_questions(["Guarded boundary"], []))
    apply_leaf_answers(leaf, res.answers)
    assert leaf.mitigated is False and leaf.mitigatedBy == ""
    assert leaf.jev["mitigated"]["heuristicMitigatedBy"] == "Guarded boundary"
