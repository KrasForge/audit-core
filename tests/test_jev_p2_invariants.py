"""Typed-decision consumers in spec reconstruction and the expression handshake.

Rows 2.18 (template gate, #3815), 2.19 (actor corroboration and power rank,
#3821) and 2.20 (expression validator, #3828) of #3714.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.models import InvariantEntry, Invariants
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

# The shared fixtures, bound by assignment so each module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

INDEX = """\
pragma solidity ^0.8.0;
contract BasketIndex {
    mapping(address => uint256) public units;
    address public oracle;
    function issue(uint256 n) external { units[msg.sender] += n; }
    function redeem(uint256 n) external { units[msg.sender] -= n; }
    function setOracle(address o) external { oracle = o; }
    function rescue(address t) external { }
}
"""

# The #3410 shape: an index/basket protocol whose fingerprint carries a stray
# ERC-4626 detection and the "vault" category.
FP_INDEX = {"category": "vault", "ercsDetected": ["ERC-4626"]}


def _run(repo, out, fp=FP_INDEX, actors=None):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import run_spec_reconstruction

    return run_spec_reconstruction(repo, fp, {}, actors or {}, {}, {},
                                   output_dir=out, skip_tools=True)


# ── 2.18 template gate (#3815) ────────────────────────────────────────────


def test_template_gate_keyless_is_the_heuristic_set(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import (
        _extract_invariants,
        _finalise_invariants,
    )

    repo = write_repo(tmp_path, {"Index.sol": INDEX})
    _, inv = _run(repo, tmp_path / "out" / "p2_threat_modeling")
    expected = _finalise_invariants(_extract_invariants(FP_INDEX, {}, {}, {}, {}), FP_INDEX, {})
    got = inv.to_dict()
    assert [e["id"] for e in got["accounting"]] == [e.id for e in expected.accounting]
    assert "jev" not in json.dumps(got)
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()


def _index_rule(name, q, state):
    return {"tpl_erc4626": 0.04, "tpl_vault_shares": 0.9,
            "tpl_lending": 0.05, "tpl_share_price": 0.2}.get(name)


def test_template_gate_rejects_4626_for_an_index_protocol(keyed, tmp_path):
    fake = keyed(_index_rule)
    out = tmp_path / "out" / "p2_threat_modeling"
    _, inv = _run(write_repo(tmp_path, {"Index.sol": INDEX}), out)
    d = inv.to_dict()
    ids = {e["id"] for e in d["accounting"]}
    assert not ids & {"acc-1", "acc-2", "acc-3"}
    assert "acc-shares-backed" in ids  # the generic share block the model admits
    gate = d["jev"]["templateGate"]
    assert gate["erc4626"]["heuristicValue"] is True and gate["erc4626"]["instantiated"] is False
    rejected = {r["block"]: r for r in d["jev"]["rejectedTemplates"]}
    assert rejected["erc4626"]["probability"] < 0.3 and rejected["erc4626"]["decisionId"]
    assert all("templateGate" in e["jev"] for e in d["accounting"] if e["origin"] == "template")
    assert len([c for c in fake.calls if "tpl_erc4626" in c[1]]) == 1  # one request
    _ids_resolve(d, out.parent)


def test_template_gate_unsure_falls_back_to_the_heuristic(keyed, tmp_path):
    keyed()  # every Noul 0.5
    _, inv = _run(write_repo(tmp_path, {"Index.sol": INDEX}), tmp_path / "o" / "p2_threat_modeling")
    assert "acc-1" in {e.id for e in inv.accounting}


# ── 2.19 actors and powers (#3821) ────────────────────────────────────────

OWNER_POWERS = [f"setParam{i}" for i in range(27)] + ["setOracle", "changeCSSR"]
ACTORS = {"actors": [
    {"name": "_rescuer", "powers": ["rescue"], "enforcedBy": {}},
    {"name": "owner", "powers": OWNER_POWERS, "enforcedBy": {"setOracle": "onlyOwner"}},
]}


def _actor_rule(name, q, state):
    actor = state["actor"]["name"]
    if name == "corroborated":
        return 0.05 if actor == "_rescuer" else 0.95
    if name.startswith("member_"):
        return 0.95
    if name.startswith("risk_"):
        power = state["actor"]["powers"][int(name.split("_")[1])]
        return 3.8 if power == "changeCSSR" else (0.2 if power.startswith("setParam") else 2.0)
    return None


def test_actor_questions_keyless_unchanged(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import _extract_invariants

    _, inv = _run(write_repo(tmp_path, {"Index.sol": INDEX}), tmp_path / "o" / "p2_threat_modeling",
                  fp={}, actors=ACTORS)
    plain = _extract_invariants({}, {}, ACTORS, {}, {})
    assert [e.id for e in inv.authorization] == [e.id for e in plain.authorization]
    assert "jev" not in json.dumps(inv.to_dict())


def test_rescuer_is_not_corroborated_and_cut_powers_carry_scores(keyed, tmp_path):
    keyed(_actor_rule)
    out = tmp_path / "o" / "p2_threat_modeling"
    _, inv = _run(write_repo(tmp_path, {"Index.sol": INDEX}), out, fp={}, actors=ACTORS)
    d = inv.to_dict()
    rescuer = [e for e in d["authorization"] if e["related"][0] == "_rescuer"]
    assert rescuer and all(e["confidence"] == "low" for e in rescuer)
    assert rescuer[0]["jev"]["corroborated"]["heuristicValue"] is True
    owner = [e for e in d["authorization"] if e["related"][0] == "owner"]
    # `changeCSSR` (no keyword, heuristic rank 1, #3569) is ranked first by its
    # Score, so the 25-cap no longer cuts it.
    assert owner[0]["related"][1] == "changeCSSR"
    cut = d["jev"]["cappedPowers"]
    assert len(cut) == len(OWNER_POWERS) - 25
    assert all(c["decisionId"] and "answer" in c for c in cut)
    _ids_resolve(d, out.parent)


# ── 2.20 expression validator (#3828) ─────────────────────────────────────


def _expr_rule(name, q, state):
    text = q["instructions"]
    return 0.1 if "totalSupply() >= target.totalAssets()" in text else 0.9


def _invariants() -> Invariants:
    return Invariants(accounting=[
        InvariantEntry(id="inv-inverted", category="accounting",
                       description="the assets held cover the shares issued",
                       expression="target.totalSupply() >= target.totalAssets()"),
        InvariantEntry(id="inv-paraphrase", category="accounting",
                       description="shares never exceed the assets backing them",
                       expression="target.totalSupply() <= target.totalAssets()"),
    ])


def test_validator_warns_on_the_inverted_relation_only(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import validate_expressions

    keyed(_expr_rule)
    inv = _invariants()
    validate_expressions(inv, None, tmp_path)
    bad, good = inv.accounting
    assert bad.jev["expressionMatches"]["state"] == "no" and "note" in bad.jev["expressionMatches"]
    assert good.jev["expressionMatches"]["state"] == "yes"
    assert "note" not in good.jev["expressionMatches"]
    # A validator never writes the expression.
    assert bad.expression == "target.totalSupply() >= target.totalAssets()"


def test_validator_keyless_writes_nothing(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.spec_reconstruction import validate_expressions

    inv = _invariants()
    before = inv.to_dict()
    validate_expressions(inv, None, tmp_path)
    assert inv.to_dict() == before


def _inv_file() -> dict:
    return {"accounting": [
        {"id": "a1", "description": "the assets held cover the shares issued",
         "category": "accounting", "expression": ""},
        {"id": "a2", "description": "shares never exceed the assets",
         "category": "accounting", "expression": "target.x() > 0"},
    ]}


def test_apply_warns_but_never_rejects_and_never_clobbers(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        apply_invariant_expressions,
    )

    keyed(_expr_rule)
    out = tmp_path / "p2_threat_modeling"
    out.mkdir()
    res = apply_invariant_expressions(_inv_file(), {
        "a1": "target.totalSupply() >= target.totalAssets()",
        "a2": "target.y() > 0",
    }, output_dir=out)
    applied = {e["invariantId"]: e for e in res["applied"]}
    assert "a1" in applied and "validationWarning" in applied["a1"]
    assert {s["invariantId"] for s in res["skipped"]} == {"a2"}  # never-clobber holds
    written = json.loads((out / "invariants.json").read_text())
    assert written["accounting"][1]["expression"] == "target.x() > 0"
    _ids_resolve(res, tmp_path)


def test_apply_keyless_unchanged(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        apply_invariant_expressions,
    )

    res = apply_invariant_expressions(_inv_file(), {"a1": "target.totalSupply() >= 1"})
    assert "validationWarning" not in json.dumps(res) and "jev" not in json.dumps(res)


# ── 2.30 blank-expression triage (#3876) ──────────────────────────────────


def _blank_invariants() -> dict:
    return {"accounting": [
        {"id": "e-scenario", "description": "only the owner may set the fee",
         "category": "authorization", "related": ["BasketIndex.setOracle"], "expression": ""},
        {"id": "e-predicate", "description": "units never exceed issued supply",
         "category": "accounting", "related": ["BasketIndex.issue"], "expression": ""},
        {"id": "e-none", "description": "the community stays friendly",
         "category": "economic", "related": [], "expression": ""},
    ]}


def _triage_rule(name, q, state):
    desc = state["invariant"]["description"]
    if name == "encodability":
        if "owner" in desc:
            return ("scenario", 0.9)
        if "units" in desc:
            return ("predicate", 0.9)
        return ("not-encodable", 0.9)
    if name == "contract":
        return ("BasketIndex", 0.9)
    return None


def test_task_file_keyless_unchanged(keyless, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    repo = write_repo(tmp_path, {"Index.sol": INDEX})
    # Same repo on both sides: member lists are resolved from it, key or no key.
    plain = prepare_invariant_expression_tasks(_blank_invariants(), repo=repo)
    got = prepare_invariant_expression_tasks(_blank_invariants(), repo=repo,
                                             output_dir=tmp_path / "p2_threat_modeling")
    assert got == plain
    assert [t["invariantId"] for t in got["tasks"]] == ["e-scenario", "e-predicate", "e-none"]


def test_tasks_carry_the_pre_score_and_predicates_come_first(keyed, tmp_path):
    from audit_core.phases.p2_threat_modeling.invariant_expressions import (
        prepare_invariant_expression_tasks,
    )

    keyed(_triage_rule)
    out = tmp_path / "p2_threat_modeling"
    res = prepare_invariant_expression_tasks(
        _blank_invariants(), repo=write_repo(tmp_path, {"Index.sol": INDEX}), output_dir=out)
    tasks = res["tasks"]
    assert [t["invariantId"] for t in tasks][0] == "e-predicate"
    assert len(tasks) == 3  # not-encodable never removes a task
    for t in tasks:
        assert {"encodability", "contract", "members"} <= set(t["jev"])
        assert t["jev"]["encodability"]["decisionId"]
        assert "issue" in t["jev"]["members"]
    # No task carries a model-written expression.
    assert "expression" not in json.dumps([t["jev"] for t in tasks])
    written = json.loads((out / "invariant-expression-tasks.json").read_text())
    assert written["tasks"][0]["invariantId"] == "e-predicate"
    _ids_resolve(res, tmp_path)
