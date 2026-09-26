"""Jev rows 2.18 / 2.19 / 2.20 (spec reconstruction) and 2.20 / 2.30 (the
invariant-expression handshake). (#3815, #3821, #3828, #3876)"""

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
    monkeypatch.setattr(jev, "_sdk_transport", _exploding_transport)
    from audit_core import jev_state
    jev_state.reset_memo()


def _ids(root: Path) -> set[str]:
    return {r["id"] for r in jev.load_decisions(root)}


VAULT = """pragma solidity ^0.8.20;
contract Basket {
    mapping(address => uint256) public units;
    address public owner;
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function issue(uint256 n) external { units[msg.sender] += n; }
    function setOwner(address o) external onlyOwner { owner = o; }
}
"""


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Basket.sol").write_text(VAULT)
    return r


# ── 2.18 / 2.19 / 2.20 in spec_reconstruction ───────────────────────────────

INDEX_FP = {"category": "vault", "ercsDetected": ["ERC-20"]}
ACTORS = {"actors": [
    {"name": "owner", "enforcedBy": {"setOwner": "onlyOwner"},
     "powers": ["issue", "setOwner", "none enforced in code - operator is never read"]},
    {"name": "_rescuer", "powers": ["rescue"]},
]}


def _spec(repo, out):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        run_spec_reconstruction,
    )

    _tm, inv = run_spec_reconstruction(repo, INDEX_FP, {}, ACTORS, {}, {},
                                       output_dir=out, skip_tools=True)
    return inv.to_dict()


def _spec_answers(name, q, state):
    if "pairs" in state:
        return 0.9
    if "fingerprint" in state:  # the template gate: an index, not a vault
        return 0.05
    actor = state["actor"]["name"]
    if name == "corroborated":
        return 0.9 if actor == "owner" else 0.02
    if name.startswith("member"):
        power = state["actor"]["powers"][int(name[6:])]
        return 0.05 if power.startswith("none") else 0.95
    if name.startswith("risk"):
        power = state["actor"]["powers"][int(name[4:])]
        return 4 if power == "setOwner" else 2
    return None


def test_spec_reconstruction_no_key_is_byte_identical(repo, tmp_path):
    out = tmp_path / "a" / "p2_threat_modeling"
    out.mkdir(parents=True)
    a = _spec(repo, out)
    b = _spec(repo, None)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert "rejectedTemplates" not in a and "cutPowers" not in a
    assert not any("jev" in e for k in ("accounting", "authorization", "lifecycle",
                                        "economic") for e in a[k])
    assert not (tmp_path / "a" / jev.DECISIONS_FILE).exists()


def test_template_gate_rejects_vault_boilerplate_for_an_index(repo, tmp_path):
    root = tmp_path / "out"
    (root / "p2_threat_modeling").mkdir(parents=True)
    heuristic = _spec(repo, None)
    assert any(e["id"] == "acc-shares-backed" for e in heuristic["accounting"])
    with jev.override_transport(StubTransport(_spec_answers)):
        inv = _spec(repo, root / "p2_threat_modeling")
    assert not any(e.get("origin") == "template"
                   for e in inv["accounting"] + inv["economic"])
    rejected = {r["template"]: r for r in inv["rejectedTemplates"]}
    assert rejected["vault-shares"]["heuristicValue"] is True
    assert rejected["vault-shares"]["jevDecisionId"] in _ids(root)


def test_template_gate_admits_and_marks(tmp_path):
    from audit_core.phases.p2_threat_modeling import spec_reconstruction as sr

    state, qs = sr.template_request({"category": "lending"}, {})
    with jev.override_transport(StubTransport(lambda n, q, s: 0.9 if n == "lending" else 0.1)):
        res = jev.session(None).ask(state, qs)
    inv = sr._extract_invariants({"category": "lending"}, {}, {}, {}, {},
                                 model={"templates": res.answers})
    acc4 = next(e for e in inv.accounting if e.id == "acc-4")
    assert acc4.jev["template"]["heuristicValue"] is True
    assert acc4.jev["template"]["jevDecisionId"]


def test_actor_corroboration_and_power_ranking(repo, tmp_path):
    root = tmp_path / "out"
    (root / "p2_threat_modeling").mkdir(parents=True)
    with jev.override_transport(StubTransport(_spec_answers)):
        inv = _spec(repo, root / "p2_threat_modeling")
    auth = {e["id"]: e for e in inv["authorization"]}
    rescuer = auth["auth-_rescuer-rescue"]
    assert rescuer["confidence"] == "low"  # #3631: not corroborated above threshold
    assert rescuer["jev"]["corroborated"]["jevDecisionId"] in _ids(root)
    owner = [e for e in inv["authorization"] if e["id"].startswith("auth-owner-")]
    assert owner[0]["id"] == "auth-owner-setowner"  # the Score ranks it first
    assert owner[0]["jev"]["powerRisk"]["heuristicValue"] == 1
    assert not any("none" in e["id"] for e in owner)


def test_power_cap_records_cut_powers_with_score():
    from audit_core.phases.p2_threat_modeling import spec_reconstruction as sr

    powers = [f"setThing{i}" for i in range(sr.MAX_POWERS_PER_ACTOR + 3)]
    actor = {"name": "admin", "enforcedBy": {"x": "onlyAdmin"}, "powers": powers}

    def answers(name, q, state):
        if name.startswith("risk"):
            return 4 if int(name[4:]) >= sr.MAX_POWERS_PER_ACTOR else 0
        return 0.95

    with jev.override_transport(StubTransport(answers)):
        state, qs = sr.actor_request(actor, {})
        res = jev.session(None).ask(state, qs)
    inv = sr._extract_invariants({}, {}, {"actors": [actor]}, {}, {},
                                 model={"actors": {"admin": res.answers}})
    assert len(inv.cutPowers) == 3
    assert all(c["jevDecisionId"] and c["level"] == 0 for c in inv.cutPowers)
    kept = {e.id for e in inv.authorization}
    assert f"auth-admin-setthing{sr.MAX_POWERS_PER_ACTOR}" in kept


def test_expression_validator_flags_an_inverted_relation():
    from audit_core.models import InvariantEntry
    from audit_core.phases.p2_threat_modeling.jev_support import expression_match_request
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        apply_expression_validation,
    )

    inverted = InvariantEntry(id="a", description="totalAssets >= totalDebt",
                              category="accounting",
                              expression="target.totalAssets() < target.totalDebt()")
    paraphrase = InvariantEntry(id="b", description="debt never exceeds assets",
                                category="accounting",
                                expression="target.totalDebt() <= target.totalAssets()")
    state, qs = expression_match_request(
        [{"id": e.id, "description": e.description, "expression": e.expression}
         for e in (inverted, paraphrase)])
    with jev.override_transport(StubTransport(lambda n, q, s: 0.05 if n == "pair0" else 0.95)):
        res = jev.session(None).ask(state, qs)
    apply_expression_validation([inverted, paraphrase], res.answers)
    assert "note" in inverted.jev["expressionStatesDescription"]
    assert "note" not in paraphrase.jev["expressionStatesDescription"]
    assert inverted.expression == "target.totalAssets() < target.totalDebt()"


# ── 2.20 in apply_invariant_expressions / 2.30 in prepare ───────────────────


def _invariants():
    return {
        "accounting": [
            {"id": "acc-1", "description": "units are backed", "category": "accounting",
             "related": ["Basket.issue"], "expression": ""},
            {"id": "acc-2", "description": "total units equal the sum of balances",
             "category": "accounting", "related": ["Basket.issue"], "expression": ""},
        ],
        "authorization": [
            {"id": "auth-1", "description": "Only owner can setOwner",
             "category": "authorization", "related": ["owner", "setOwner"],
             "expression": ""},
        ],
        "lifecycle": [], "economic": [],
    }


def test_prepare_no_key_is_byte_identical(repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    a = prepare_invariant_expression_tasks(_invariants(), repo=repo,
                                           output_dir=tmp_path / "p2_threat_modeling")
    b = prepare_invariant_expression_tasks(_invariants())
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert not any(k in t for t in a["tasks"]
                   for k in ("encodability", "contract", "members", "jev"))
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def test_prepare_triages_and_orders_tasks(repo, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    labels = {"acc-1": "not-encodable", "acc-2": "needs-scenario",
              "auth-1": "single-contract-predicate"}

    def answers(name, q, state):
        if name == "encodability":
            return labels[state["invariant"]["id"]]
        return "Basket"

    with jev.override_transport(StubTransport(answers)):
        out = prepare_invariant_expression_tasks(
            _invariants(), repo=repo, output_dir=tmp_path / "p2_threat_modeling")
    tasks = out["tasks"]
    assert [t["invariantId"] for t in tasks] == ["auth-1", "acc-2", "acc-1"]
    ids = _ids(tmp_path)
    for t in tasks:
        assert t["encodability"] == labels[t["invariantId"]]
        assert t["contract"] == "Basket" and "issue" in t["members"]
        assert t["jev"]["encodability"]["jevDecisionId"] in ids
        assert "expression" not in t  # triage only: no model-written expression
    assert out["taskCount"] == 3  # not-encodable never removes a task


def test_apply_validator_warns_but_never_rejects(tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        apply_invariant_expressions,
    )

    props = [{"invariantId": "acc-1", "expression": "target.units(address(0)) > 1"},
             {"invariantId": "acc-2", "expression": "target.totalUnits() >= 0"}]
    plain = apply_invariant_expressions(_invariants(), props)
    assert all("validationWarning" not in a and "jev" not in a for a in plain["applied"])
    stub = StubTransport(lambda n, q, s: 0.05 if n == "pair0" else 0.9)
    with jev.override_transport(stub):
        out = apply_invariant_expressions(_invariants(), props,
                                          output_dir=tmp_path / "p2_threat_modeling")
    by = {a["invariantId"]: a for a in out["applied"]}
    assert set(by) == {"acc-1", "acc-2"}  # nothing rejected on the model answer
    assert "validationWarning" in by["acc-1"]
    assert "validationWarning" not in by["acc-2"]
    assert by["acc-1"]["jev"]["expressionStatesDescription"]["jevDecisionId"] in _ids(tmp_path)
