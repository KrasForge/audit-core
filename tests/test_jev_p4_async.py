"""Phase 4 typed-decision consumer, row 4.12: async-composition hazards (#3904).

Checked three ways: with no key the transport is never called and the artifact
is the template classification byte for byte; with a stubbed transport the
answers land in hazard / lifecyclePhase / severity with the template value
beside each as ``heuristicValue``; and the issue's acceptance: two bridge
targets with different replay protection no longer classify identically.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.async_composition_review import (
    ask_boundary_questions,
    run_async_composition_review,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, _state_text, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

GUARDED = """\
pragma solidity ^0.8.0;
contract Receiver {
    mapping(bytes32 => bool) public consumed;
    function lzReceive(bytes32 guid, bytes calldata payload) external {
        require(!consumed[guid], "replayed");
        consumed[guid] = true;
        _credit(payload);
    }
    function _credit(bytes calldata p) internal {}
}
"""

UNGUARDED = """\
pragma solidity ^0.8.0;
contract Receiver {
    function lzReceive(bytes32 guid, bytes calldata payload) external {
        _credit(payload);
    }
    function _credit(bytes calldata p) internal {}
}
"""


def _surface() -> dict:
    return {"asyncBoundaries": [
        {"pattern": "bridge-message", "files": ["src/Receiver.sol"]},
        {"pattern": "withdrawal-queue", "files": ["src/Receiver.sol"]},
    ]}


def _rule(name, q, state):
    text = _state_text(state)
    if name == "b0_hazard":
        # A receiver that records the guid is not replayable; one that does
        # not is. The stub reads the code, as the model would.
        return ("reentrancy", 0.9) if "consumed[guid]" in text else ("replay", 0.92)
    if name == "b0_phase":
        return ("callback", 0.9)
    if name == "b0_severity":
        return 1.0 if "consumed[guid]" in text else 2.0
    return None  # boundary b1: unsure on every question


def _run(tmp_path, text, sub):
    repo = write_repo(tmp_path / sub, {"Receiver.sol": text})
    out = tmp_path / sub / "out" / "p4_manual_review"
    answers = ask_boundary_questions(_surface(), repo=repo, output_dir=out)
    return run_async_composition_review(_surface(), jev_answers=answers), out


def test_keyless_is_the_template_classification(keyless, tmp_path):
    before = run_async_composition_review(_surface())
    repo = write_repo(tmp_path, {"Receiver.sol": UNGUARDED})
    answers = ask_boundary_questions(_surface(), repo=repo, output_dir=tmp_path / "o")
    assert answers == {}
    after = run_async_composition_review(_surface(), jev_answers=answers)
    assert json.dumps(after, sort_keys=True) == json.dumps(before, sort_keys=True)
    assert "jev" not in json.dumps(after)
    assert not (tmp_path / "o" / jev.DECISIONS_FILE).exists()


def test_one_request_carries_every_boundary(keyed, tmp_path):
    fake = keyed(_rule)
    _run(tmp_path, UNGUARDED, "a")
    assert len(fake.calls) == 1
    state, questions = fake.calls[0]
    assert {"b0_hazard", "b0_phase", "b0_severity", "b1_hazard"} <= set(questions)
    assert "lzReceive" in _state_text(state)  # the handler code is the state


def test_different_replay_protection_gives_different_rows(keyed, tmp_path):
    """#2441: two bridge targets no longer get byte-identical hazard rows."""
    keyed(_rule)
    guarded, out_g = _run(tmp_path, GUARDED, "g")
    unguarded, out_u = _run(tmp_path, UNGUARDED, "u")
    g = next(i for i in guarded["items"] if i["site"] == "bridge-message")
    u = next(i for i in unguarded["items"] if i["site"] == "bridge-message")
    assert g["hazard"] == "reentrancy" and u["hazard"] == "replay"
    assert g["severity"] == "medium" and u["severity"] == "high"
    assert g != u
    # heuristicValue: the template value sits beside every answer.
    for item in (g, u):
        assert item["jev"]["hazard"]["heuristicValue"] == "reentrancy"
        assert item["jev"]["lifecyclePhase"]["heuristicValue"] == "callback"
        assert item["jev"]["severity"]["heuristicValue"] == "high"
    _ids_resolve(unguarded, out_u)


def test_unsure_answers_keep_the_template_values(keyed, tmp_path):
    keyed(_rule)
    res, _ = _run(tmp_path, UNGUARDED, "x")
    template = run_async_composition_review(_surface())
    t = next(i for i in template["items"] if i["site"] == "withdrawal-queue")
    w = next(i for i in res["items"] if i["site"] == "withdrawal-queue")
    assert (w["hazard"], w["lifecyclePhase"]) == (t["hazard"], t["lifecyclePhase"])
    assert w["jev"]["hazard"]["heuristicValue"] == t["hazard"]


def test_replay_hazard_routes_to_the_cross_chain_lane():
    from audit_core.phases.p4_manual_review.lane_briefing import async_boundary_leads

    leads = async_boundary_leads({"items": [
        {"id": "AC001", "site": "bridge-message", "hazard": "replay",
         "lifecyclePhase": "callback", "files": ["src/R.sol"]}]})
    assert [lead["lane"] for lead in leads] == ["cross-chain"]
