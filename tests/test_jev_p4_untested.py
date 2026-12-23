"""Phase 4 typed-decision consumer, row 4.21: untested-invariant task triage (#3919).

The p4 tasks run the same encodability and contract Choices Phase 2 asks (row
2.30). Checked three ways: with no key the task list is today's, byte for
byte; with a stubbed transport each task carries the encodability class, the
contract answer and a decision id that resolves, predicates come first, and
the artifact position rides beside the answer as ``heuristicValue``; and the
apply step never reads a model value into ``expression``.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.untested_invariant_expressions import (
    apply_untested_invariant_expressions,
    prepare_untested_invariant_expression_tasks,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

VAULT = """\
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalShares;
    function redeem(uint256 s) external { totalShares -= s; }
}
"""

UNTESTED = {"invariants": [
    {"id": "UI-001", "description": "only the owner may pause", "category": "access",
     "source": "Vault"},
    {"id": "UI-002", "description": "totalShares never exceeds the sum of balances",
     "category": "accounting", "source": "Vault"},
]}


def _rule(name, q, state):
    desc = state["invariant"]["description"]
    if name == "encodability":
        return ("predicate", 0.9) if "totalShares" in desc else ("scenario", 0.9)
    if name == "contract":
        return ("Vault", 0.9)
    return None


def _prepare(tmp_path):
    repo = write_repo(tmp_path, {"Vault.sol": VAULT})
    out = tmp_path / "out" / "p4_manual_review"
    return prepare_untested_invariant_expression_tasks(
        UNTESTED, public_members=["totalShares"], output_dir=out, repo=repo), out


def test_keyless_tasks_are_todays_tasks(keyless, tmp_path):
    after, out = _prepare(tmp_path)
    # Same repo on both sides: member lists are resolved from it, key or no key.
    before = prepare_untested_invariant_expression_tasks(
        UNTESTED, public_members=["totalShares"], repo=write_repo(tmp_path, {"Vault.sol": VAULT}))
    assert {t["context"]["publicMembersOf"] for t in after["tasks"]} == {"Vault"}
    assert json.dumps(after, sort_keys=True) == json.dumps(before, sort_keys=True)
    assert "jev" not in json.dumps(after)
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_tasks_carry_the_shared_triage_and_predicates_lead(keyed, tmp_path):
    fake = keyed(_rule)
    res, out = _prepare(tmp_path)
    assert len(fake.calls) == 2
    assert [t["invariantId"] for t in res["tasks"]] == ["UI-002", "UI-001"]
    by_id = {t["invariantId"]: t for t in res["tasks"]}
    assert by_id["UI-002"]["jev"]["encodability"]["answer"] == "predicate"
    assert by_id["UI-002"]["jev"]["encodability"]["heuristicValue"] == 1
    assert by_id["UI-001"]["jev"]["encodability"]["heuristicValue"] == 0
    assert by_id["UI-002"]["jev"]["contract"]["answer"] == "Vault"
    decisions = jev.load_decisions(out.parent)["decisions"]
    assert all(d["consumer"].startswith("p4_manual_review/") for d in decisions)
    _ids_resolve(res, out.parent)


def test_apply_never_reads_a_model_value_into_expression(keyed, tmp_path):
    keyed(_rule)
    _, out = _prepare(tmp_path)
    (out / "untested-invariants.json").write_text(json.dumps(UNTESTED))
    res = apply_untested_invariant_expressions(out, {})
    rows = json.loads((out / "untested-invariants.json").read_text())["invariants"]
    assert not any(str(r.get("expression") or "") for r in rows)
    assert not res.get("applied")
