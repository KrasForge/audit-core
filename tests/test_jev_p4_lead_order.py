"""Phase 4 typed-decision consumer, row 4.17: read order and gate inside a lane (#3914).

Checked three ways: with no answers the briefing is untouched (feed order, the
high-confidence gate); with a stubbed transport every lead of a lane is asked
in one request, the Score orders the lane, a confident "not worth it" sorts a
lead last without dropping it, and a confident "worth it" promotes a
below-gate prior-art row; and every answer carries its feed position or gate
verdict as ``heuristicValue``.
"""

from __future__ import annotations

import copy
import json

from audit_core.phases.p4_manual_review.lane_briefing import (
    apply_lead_answers,
    ask_lead_questions,
    build_briefing,
)
from tests import jev_p2_stub as stub
from tests.jev_p2_stub import _ids_resolve

_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

EXPLOITS = {"matches": [
    {"matchId": "KE-1", "exploitName": "Nomad", "bugClass": "bridge root",
     "confidence": "high", "pattern": "zero root accepted"},
    {"matchId": "KE-2", "exploitName": "Wormhole", "bugClass": "bridge signature",
     "confidence": "medium", "pattern": "unchecked guardian set"},
    {"matchId": "KE-3", "exploitName": "Qubit", "bugClass": "bridge deposit",
     "confidence": "low", "pattern": "zero-address token treated as ETH"},
]}

ASYNC = {"items": [
    {"id": "AC001", "site": "bridge-message", "hazard": "ordering",
     "lifecyclePhase": "callback", "files": ["src/B.sol"], "reviewerPrompt": "p1"},
    {"id": "AC002", "site": "bridge-message", "hazard": "double-claim",
     "lifecyclePhase": "claim", "files": ["src/B.sol"], "reviewerPrompt": "p2"},
]}


def _brief() -> dict:
    return build_briefing([], {}, known_exploits=EXPLOITS, async_composition=ASYNC)


def _rule(name, q, state):
    leads = {r["key"]: r for r in state["leads"]}
    key, field = name.split("_", 1)
    lead = leads[key]
    lid = lead["leadId"]
    if field == "worth":
        if lid == "L-prior-KE-2":
            return 0.9   # promoted out of the appendix
        if lid == "L-prior-KE-3":
            return 0.1   # stays in the appendix
        return 0.05 if lid.startswith("L-async-AC001") else 0.8
    return 4.0 if lid.startswith("L-async-AC002") else 2.0


def _cross(b):
    return next(e for e in b["laneBriefings"] if e["lane"] == "cross-chain")


def test_no_answers_leave_the_briefing_untouched(keyless, tmp_path):
    b = _brief()
    before = copy.deepcopy(b)
    answers = ask_lead_questions(b, repo=None, known_exploits=EXPLOITS,
                                 output_dir=tmp_path)
    assert answers == {}
    assert apply_lead_answers(b, answers, known_exploits=EXPLOITS) == before
    assert "jev" not in json.dumps(b)
    # Today's gate: only the high-confidence prior art reaches a lane.
    ids = [lead["leadId"] for lead in _cross(b)["leads"]]
    assert "L-prior-KE-1" in ids and "L-prior-KE-2" not in ids


def test_score_orders_the_lane_and_the_gate_promotes(keyed, tmp_path):
    fake = keyed(_rule)
    b = _brief()
    answers = ask_lead_questions(b, repo=None, known_exploits=EXPLOITS, output_dir=tmp_path)
    # One request per lane, every lead (and the lane's appendix rows) in it.
    lanes_asked = [s["lane"] for s, _ in fake.calls]
    assert len(lanes_asked) == len(set(lanes_asked))
    out = apply_lead_answers(b, answers, known_exploits=EXPLOITS)
    ids = [lead["leadId"] for lead in _cross(out)["leads"]]
    assert ids[0].startswith("L-async-AC002")        # highest Score first
    assert ids[-1].startswith("L-async-AC001")       # "not worth it": last, kept
    assert "L-prior-KE-2" in ids                      # promoted from the appendix
    assert "L-prior-KE-3" not in ids                  # a confident no stays out
    assert any(r["exploit"] == "Qubit" for r in out["priorArtAppendix"])
    for lead in _cross(out)["leads"]:
        assert "heuristicValue" in lead["jev"]["order"]
        assert "heuristicValue" in lead["jev"]["worth"]
    promoted = next(lead for lead in _cross(out)["leads"] if lead["leadId"] == "L-prior-KE-2")
    assert promoted["jev"]["worth"]["heuristicValue"] is False
    assert out["summary"]["leadCount"] == sum(e["leadCount"] for e in out["laneBriefings"])
    _ids_resolve(out, tmp_path)
