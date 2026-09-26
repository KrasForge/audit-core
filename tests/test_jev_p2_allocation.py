"""Phase 2 typed-decision (Jev) consumers, part B: rows 2.16, 2.17 and 2.21. (#3714)

Every consumer is tested both ways: with ``TYPESAFE_API_KEY`` unset (the
conftest default) the artefact must be byte-identical to the heuristic one and
no request may be attempted; with a stub transport the answer must land beside
the heuristic value it replaced, carrying a decision id that resolves in
``jev-decisions.json``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport


def _exploding_transport(*_a, **_k):
    raise AssertionError("no Jev request may be attempted without the key")


@pytest.fixture(autouse=True)
def _no_network(monkeypatch):
    """Any accidental SDK call fails loudly instead of reaching the network."""
    monkeypatch.setattr(jev, "_sdk_transport", _exploding_transport)
    from audit_core import jev_state
    jev_state.reset_memo()


def _decision_ids(root: Path) -> set[str]:
    return {r["id"] for r in jev.load_decisions(root)}


def _write(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "bal");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "send");
        balances[msg.sender] -= amount;
    }

    function setOwner(address o) external onlyOwner {
        owner = o;
    }
}
"""


@pytest.fixture
def vault_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Vault.sol", VAULT)
    return repo


# ── 2.16 / 2.17: review allocation ──────────────────────────────────────────


def _queue() -> dict:
    return {"reviewQueue": [
        {"priority": 2, "entryPoint": "Vault.withdraw", "accessControl": ""},
        {"priority": 2, "entryPoint": "Vault.deposit", "accessControl": ""},
        {"priority": 3, "entryPoint": "Vault.setOwner", "accessControl": "onlyOwner"},
        {"priority": 1, "entryPoint": "src/Vault.sol (unbounded-loop)",
         "accessControl": "dos-vector"},
    ]}


def _allocation(repo: Path, root: Path) -> dict:
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        run_review_allocation,
    )

    return run_review_allocation(_queue(), repo=repo, jev_root=root).to_dict()


def test_review_allocation_no_key_is_byte_identical(vault_repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        run_review_allocation,
    )

    with_repo = run_review_allocation(_queue(), repo=vault_repo, jev_root=tmp_path).to_dict()
    without = run_review_allocation(_queue()).to_dict()
    assert json.dumps(with_repo, sort_keys=True) == json.dumps(without, sort_keys=True)
    assert all("jev" not in a for a in with_repo["allocations"])
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def _lane_answers(name, q, state):
    fn = state.get("name") if isinstance(state, dict) else ""
    if name == "risk":
        return {"withdraw": 5, "deposit": 2, "setOwner": 3}.get(fn, 0)
    if name == "hours":
        return {"withdraw": 2, "deposit": 0, "setOwner": 0}.get(fn, 0)
    if name == "primaryLane":
        return "reentrancy-composition" if fn == "withdraw" else "accounting"
    if q.get("type") == "noul":
        wanted = {"withdraw": {"reentrancy-composition", "accounting"},
                  "deposit": {"accounting"}, "setOwner": {"access-control"}}
        return 0.9 if name in wanted.get(fn, set()) else 0.1
    return None


def test_review_allocation_model_routes_lanes_and_scores(vault_repo, tmp_path):
    stub = StubTransport(_lane_answers)
    with jev.override_transport(stub):
        out = _allocation(vault_repo, tmp_path)
    by = {a["entryPoint"]: a for a in out["allocations"]}
    w = by["Vault.withdraw"]
    assert w["lane"] == "reentrancy-composition"
    assert set(w["lanes"]) >= {"reentrancy-composition", "accounting"}
    # the substring table's answer is kept, and every model lane has an id
    assert w["jev"]["lanes"]["heuristicValue"] == ["accounting"]
    ids = _decision_ids(tmp_path)
    for lane in w["lanes"]:
        assert w["jev"]["lanes"]["byLane"][lane]["jevDecisionId"] in ids
    # 2.17: the Scores replace the additive weights, heuristic kept
    assert w["risk"] == 16 and w["hours"] == 3
    assert w["jev"]["risk"]["heuristicValue"] != 16
    assert w["jev"]["risk"]["jevDecisionId"] in ids
    assert by["Vault.setOwner"]["lanes"] == ["accounting", "access-control"] or \
        "access-control" in by["Vault.setOwner"]["lanes"]
    # 3 distinct risk levels among the scored loci (#3570 acceptance, offline)
    assert len({by[k]["risk"] for k in ("Vault.withdraw", "Vault.deposit",
                                        "Vault.setOwner")}) == 3
    # the DoS label resolves to no body: heuristics only, no provenance
    dos = by["src/Vault.sol (unbounded-loop)"]
    assert "jev" not in dos and dos["lane"] == "business-logic"
    # two requests per locus (shared lane request + score request), 3 loci
    assert len(stub.calls) == 6


def test_review_allocation_reaches_the_3413_lanes(vault_repo, tmp_path):
    """Reentrancy, spec-conformance and AA each receive a locus under the model."""
    from audit_core.phases.p2_threat_modeling.review_allocation import (
        run_review_allocation,
    )

    def answers(name, q, state):
        fn = state.get("name")
        lanes = {"withdraw": "reentrancy-composition", "deposit": "spec-conformance",
                 "setOwner": "account-abstraction"}
        if name == "primaryLane":
            return lanes.get(fn)
        if q.get("type") == "noul":
            return 0.9 if lanes.get(fn) == name else 0.05
        return 1

    with jev.override_transport(StubTransport(answers)):
        out = run_review_allocation(
            _queue(), repo=vault_repo, jev_root=tmp_path,
            fingerprint={"ercsDetected": ["ERC-4337"]}).to_dict()
    covered = {c["lane"]: c["loci"] for c in out["laneCoverage"]}
    for lane in ("reentrancy-composition", "spec-conformance", "account-abstraction"):
        assert covered[lane] >= 1, lane


def test_lane_facts_are_the_shared_state_shape():
    from audit_core.phases.p2_threat_modeling.review_allocation import lane_facts

    facts = lane_facts("Vault.withdraw(uint256)",
                       fingerprint={"ercsDetected": ["ERC-4626", "ERC-20"],
                                    "category": "bridge"},
                       expected_policies={"policies": [{"function": "withdraw"}]})
    assert facts == {"ercs": ["ERC-20", "ERC-4626"], "accountAbstractionSurface": False,
                     "bridgeSurface": True, "policyTarget": True}


def test_lane_request_shares_one_decision_with_p4(vault_repo, tmp_path):
    """p4 4.16 asking the same shared request hits the p2 cache: one decision id."""
    from audit_core.jev_questions import review_lane_request
    from audit_core.phases.p2_threat_modeling.review_allocation import lane_facts

    stub = StubTransport(_lane_answers)
    with jev.override_transport(stub):
        _allocation(vault_repo, tmp_path)
        n = len(stub.calls)
        state, qs = review_lane_request(vault_repo, "src/Vault.sol", 14,
                                        lane_facts("Vault.withdraw"))
        with jev.session(tmp_path, phase="p4") as js:
            res = js.ask(state, qs, consumer="p4_manual_review/x.json#routes")
    assert len(stub.calls) == n  # served from the p2 cache
    assert res.cached


# ── 2.21: doc policies ──────────────────────────────────────────────────────

STAKING = """pragma solidity ^0.8.0;
contract Staking {
    mapping(address => uint256) public staked;
    function stake(uint256 a) external { staked[msg.sender] += a; }
    function harvest() external {}
    function pause() external {}
}
"""

# The regex gate rejects the first sentence (no modal, no stem it knows); the
# identifier-overlap pass cannot link the second to `harvest`.
README = ("# Staking\n\n"
          "Stakers receive emissions in proportion to their stake at the snapshot.\n\n"
          "Rewards are distributed pro rata to staked balance.\n\n"
          "This repository uses Foundry for its tests and deploy scripts.\n")


def _staking_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo, "src/Staking.sol", STAKING)
    _write(repo, "README.md", README)
    return repo


def _policy_answers(name, q, state):
    sent = state.get("sentence", "")
    policy = "Foundry" not in sent
    if name == "isPolicy":
        return 0.95 if policy else 0.05
    if name == "valueAffecting":
        return 0.9 if policy else 0.1
    if name == "category":
        return "reward-basis"
    if name == "function":
        return "Staking.harvest" if policy else "none"
    return None


def test_expected_policies_no_key_is_byte_identical(tmp_path):
    from audit_core.phases.p2_threat_modeling import expected_policies as ep

    repo = _staking_repo(tmp_path)
    a = ep.run_expected_policies(repo, output_dir=tmp_path / "out" / "p2_threat_modeling")
    assert all("jev" not in p for p in a["policies"])
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()
    b = ep.run_expected_policies(repo)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_expected_policies_model_gates_and_links(tmp_path):
    from audit_core.phases.p2_threat_modeling import expected_policies as ep
    from audit_core.phases.p2_threat_modeling.review_allocation import policy_targets

    repo = _staking_repo(tmp_path)
    root = tmp_path / "out"
    heuristic = ep.run_expected_policies(repo)
    assert not any("proportion" in p["statement"] for p in heuristic["policies"])
    with jev.override_transport(StubTransport(_policy_answers)):
        art = ep.run_expected_policies(repo, output_dir=root / "p2_threat_modeling")
    docs = {p["statement"]: p for p in art["policies"] if p["source"] == "doc"}
    gated = next(p for s, p in docs.items() if "proportion" in s)
    assert gated["jev"]["isPolicy"]["heuristicValue"] is False
    assert gated["function"] == "harvest"
    assert gated["locus"] == "src/Staking.sol:5"
    assert gated["category"] == "reward-basis"
    pro_rata = next(p for s, p in docs.items() if "pro rata" in s)
    assert pro_rata["function"] == "harvest"
    assert "function" in pro_rata["jev"]
    assert not any("Foundry" in s for s in docs)  # a rejected sentence is not added
    ids = _decision_ids(root)
    for p in docs.values():
        for prov in p["jev"].values():
            assert prov["jevDecisionId"] in ids
    assert "harvest" in policy_targets(art)


def test_function_choice_never_touches_a_natspec_policy():
    from audit_core.models import ExpectedPolicy
    from audit_core.phases.p2_threat_modeling.expected_policies import (
        apply_doc_policy_answers,
        doc_policy_questions,
    )

    natspec = ExpectedPolicy(source="natspec", locus="src/A.sol:9", function="f",
                             statement="Fees must go to the treasury always.")
    stub = StubTransport(lambda n, q, s: {"isPolicy": 0.9, "category": "fee-routing",
                                          "valueAffecting": 0.9, "function": "A.g"}[n])
    with jev.override_transport(stub):
        res = jev.session(None).ask({"sentence": natspec.statement},
                                    doc_policy_questions(["A.g"]))
    out = apply_doc_policy_answers([natspec], [(natspec.statement, "")],
                                   [res.answers], {"A.g": "src/A.sol:3"})
    assert out[0].function == "f" and out[0].locus == "src/A.sol:9"
