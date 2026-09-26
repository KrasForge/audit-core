"""2.12: does fixing guard G close finding F? (#3782)"""

from __future__ import annotations

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p2_threat_modeling.mitigation_cutset import (
    ask_guard_joins,
    candidate_joins,
    remediation_priority,
    run_mitigation_cutset,
)
from tests.test_jev_p2 import _decisions, _no_jev_keys

_CUT = {"status": "run", "fixes": [
    {"id": "FIX-001", "rank": 1, "leaf": "Storage slot collision after upgrade (shifted layout)"},
    {"id": "FIX-002", "rank": 2, "leaf": "Withdraw callback reentrancy drain via external hook"},
]}
_FINDINGS = {"findings": [
    {"id": "F-1", "title": "Withdraw callback reentrancy drain",
     "description": "external hook re-enters withdraw"},
    {"id": "F-2", "title": "Withdraw callback emits wrong event",
     "description": "hook ordering of the withdraw event"},
    {"id": "F-3", "title": "Storage slot collision after upgrade",
     "description": "shifted layout in the upgrade path"},
]}
_NO_UPGRADE = {"upgradeSurface": "none-found"}


def _closes(name, q, state):
    return 0.9 if state["finding"]["id"] == "F-1" else 0.2


def test_no_key_asks_nothing_and_writes_no_guard_joins(tmp_path):
    assert ask_guard_joins(tmp_path, _CUT, _FINDINGS) == []
    scen = {"status": "run", "scenarios": [{"id": "SCN-001", "leaves": ["a"]}]}
    out = run_mitigation_cutset(scen, output_dir=tmp_path / "p2_threat_modeling",
                                findings=_FINDINGS)
    _no_jev_keys(out.to_dict())
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def test_upgrade_guard_is_not_a_candidate_without_an_upgrade_surface():
    pairs = candidate_joins(_CUT, _FINDINGS, scope=_NO_UPGRADE)
    assert {fix["id"] for fix, _ in pairs} == {"FIX-002"}


def test_model_decides_which_token_joins_are_closures(tmp_path):
    stub = StubTransport(_closes)
    with jev.override_transport(stub):
        joins = ask_guard_joins(tmp_path, _CUT, _FINDINGS, scope=_NO_UPGRADE)
    assert {(j["fixId"], j["findingId"], j["closes"]) for j in joins} == {
        ("FIX-002", "F-1", True), ("FIX-002", "F-2", False)}
    ids = _decisions(tmp_path)
    assert all(j["jevDecisionId"] in ids for j in joins)
    # The shared 2.12 / 9.14 request: guard and finding records, one Noul.
    assert set(stub.calls[0]["questions"]) == {"closes"}

    rows, _notes = remediation_priority(dict(_CUT, guardJoins=joins), findings=_FINDINGS,
                                        scope=_NO_UPGRADE)
    fix = next(r for r in rows if r["id"] == "FIX-002")
    assert fix["findingIds"] == ["F-1"] and fix["joinConfidence"] == "model"
    assert fix["jev"]["findingIds"]["heuristicValue"] == ["F-1", "F-2"]
    assert fix["jev"]["findingIds"]["joins"][0]["jevDecisionId"] in ids


def test_remediation_priority_without_guard_joins_is_unchanged():
    rows, _ = remediation_priority(_CUT, findings=_FINDINGS, scope=_NO_UPGRADE)
    fix = next(r for r in rows if r["id"] == "FIX-002")
    assert fix["joinConfidence"] == "keyword" and "jev" not in fix
