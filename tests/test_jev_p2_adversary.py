"""2.13: adversary-hypothesis plausibility from the lens preconditions (#3787)."""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p2_threat_modeling.adversary_hypotheses import run_adversary_hypotheses
from tests.test_jev_p2 import _decisions, _no_jev_keys, _p2, _validate_clean

_VF = {"valueCustody": {"direct": "src/Vault.sol"}}


def _actors(custody_powers: bool) -> dict:
    powers = ["withdrawAll (src/Vault.sol)"] if custody_powers else ["setName (src/Meta.sol)"]
    return {"actors": [
        {"name": "operator", "trustLevel": "trusted", "powers": powers},
        {"name": "guardian", "trustLevel": "trusted", "powers": powers},
    ]}


def _answer(name, q, state):
    """Two actors jointly reach custody only when their powers move funds."""
    reach = "withdrawAll" in json.dumps(state["actors"])
    return 0.8 if reach else 0.2


def _collusion(out):
    return next(h for h in out["hypotheses"] if h["lens"] == "collusion")


def test_no_key_keeps_the_formula(tmp_path):
    out = run_adversary_hypotheses(tmp_path, actors=_actors(True), value_flow=_VF,
                                   output_dir=_p2(tmp_path))
    _no_jev_keys(out)
    assert _collusion(out)["plausibility"] == 0.67


def test_collusion_plausibility_follows_the_custody_reach(tmp_path):
    with jev.override_transport(StubTransport(_answer)):
        reach = run_adversary_hypotheses(tmp_path / "a", actors=_actors(True), value_flow=_VF,
                                         output_dir=_p2(tmp_path / "a"))
        none = run_adversary_hypotheses(tmp_path / "b", actors=_actors(False), value_flow=_VF,
                                        output_dir=_p2(tmp_path / "b"))
    a, b = _collusion(reach), _collusion(none)
    assert a["plausibility"] > b["plausibility"]
    assert a["jev"]["plausibility"]["heuristicValue"] == 0.67
    assert a["jev"]["plausibility"]["jevDecisionId"] in _decisions(tmp_path / "a")
    assert len(a["jev"]["plausibility"]["preconditions"]) == 3
    assert a["score"] == round(a["estProfit"] * a["plausibility"], 4)
    _validate_clean(tmp_path / "a", reach, "adversary-hypotheses.json")
