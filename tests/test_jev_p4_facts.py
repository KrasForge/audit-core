"""Phase 4 typed-decision consumer, row 4.15: lane-briefing structural facts (#3910).

Checked three ways: with no key the transport is never called and the briefing
is the hint-word briefing; with a stubbed transport each candidate function is
asked one Noul per fact kind in one request, a confident "no" suppresses a
hint-word fact (kept on the record), a confident "yes" emits one the hint words
missed, and every kept fact carries its hint-word verdict as
``heuristicValue``; and the #3755 acceptance: a receiver that merely looks
caller-chosen is no longer a fact, while the genuinely caller-chosen one stays.
"""

from __future__ import annotations

import json

from audit_core import jev
from audit_core.phases.p4_manual_review.lane_briefing import (
    extract_structural_facts,
    run_lane_briefing,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve, write_repo

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

ROUTER = """\
pragma solidity ^0.8.0;
interface IRouter { function swap(uint256 a) external; }
interface IHook { function run() external; }
interface IHelper { function addFunds(uint256 a) external; }
contract Router {
    address public router;          // set by governance only
    mapping(uint256 => address) public hooks;
    function setRouter(address r) external { require(msg.sender == address(0x1)); router = r; }
    function swapVia(uint256 a) external {
        IRouter(router).swap(a);
    }
    function fulfill(address callTo, uint256 a) external {
        IHelper(callTo).addFunds(a);
    }
    function register(uint256 id, address h) external { hooks[id] = h; }
    function execute(uint256 id) external {
        address h = hooks[id];
        IHook(h).run();
    }
}
"""


def _rule(name, q, state):
    fn = state.get("name") if isinstance(state, dict) else ""
    if name == "attacker_controlled_call":
        # `router` is governance-set: looks caller-chosen, is not. `callTo` is
        # a parameter, and `hooks[id]` is a record the caller wrote.
        return {"swapVia": 0.05, "fulfill": 0.95, "execute": 0.9}.get(fn, 0.1)
    return 0.1  # no other fact kind holds here


def _repo(tmp_path):
    return write_repo(tmp_path, {"Router.sol": ROUTER})


def _cc(res):
    return {f["subject"]: f for f in res["structuralFacts"]
            if f["kind"] == "attacker-controlled-call"}


def test_keyless_briefing_is_the_hint_word_briefing(keyless, tmp_path):
    repo = _repo(tmp_path)
    res = run_lane_briefing(repo, output_dir=tmp_path / "out")
    assert "jev" not in json.dumps(res)
    assert not (tmp_path / "out" / jev.DECISIONS_FILE).exists()
    # The hint word `router` reads as caller-chosen today: the #3755 shape.
    assert "swapVia() calls router" in _cc(res)
    src = [("src/Router.sol", ROUTER)]
    assert [r["id"] for r in res["structuralFacts"]] == [
        f.id for f in extract_structural_facts(src)]


def test_model_suppresses_the_false_fact_and_keeps_the_true_one(keyed, tmp_path):
    fake = keyed(_rule)
    repo = _repo(tmp_path)
    out = tmp_path / "out" / "p4_manual_review"
    res = run_lane_briefing(repo, output_dir=out)
    cc = _cc(res)
    assert "swapVia() calls router" not in cc          # suppressed at a confident no
    assert "fulfill() calls callTo" in cc              # the true one stays
    assert cc["fulfill() calls callTo"]["jev"]["fact"]["heuristicValue"] is True
    # The hint words missed `execute`; the model emits it, recorded as such.
    emitted = [f for f in res["structuralFacts"]
               if f["kind"] == "attacker-controlled-call" and f["subject"] == "execute"]
    assert emitted and emitted[0]["jev"]["fact"]["heuristicValue"] is False
    # The suppressed fact is on the record, not lost.
    sup = res["jev"]["suppressedFacts"]
    assert [s["subject"] for s in sup] == ["swapVia() calls router"]
    assert sup[0]["jev"]["fact"]["state"] == "no"
    # One request per candidate function, every fact kind in it (the other
    # requests are the per-lane read-order ones, #3914).
    fact_calls = [q for s, q in fake.calls if "attacker_controlled_call" in q]
    assert fact_calls and all(len(q) == 10 for q in fact_calls)
    _ids_resolve(res, out.parent)


def test_unsure_answers_keep_the_hint_word_facts(keyed, tmp_path):
    keyed()  # every Noul at 0.5: unknown
    repo = _repo(tmp_path)
    res = run_lane_briefing(repo, output_dir=tmp_path / "o")
    assert "swapVia() calls router" in _cc(res)
    assert "suppressedFacts" not in res.get("jev", {})
