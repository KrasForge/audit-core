"""Phase 4 part A typed-model consumers: 4.1-4.11. (#3716)

Each consumer is exercised twice: with ``TYPESAFE_API_KEY`` unset (the test
default), where no state is built and no Jev-only field appears, and through
``jev.override_transport(StubTransport(fn))``, where the answer lands in the
record with its ``jevDecisionId`` and the heuristic kept as ``heuristicValue``.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p4_manual_review import jev_review
from audit_core.phases.p4_manual_review.automated_review_prep import run_automated_review_prep
from audit_core.phases.p4_manual_review.business_logic_review import run_business_logic_review
from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review
from audit_core.phases.p4_manual_review.semi_automated_review import (
    aggregate_coverage_gaps,
    run_semi_automated_review,
)
from audit_core.review_routing import lane_routing_block

_JEV_KEYS = {"jev", "guardKind", "heuristicValue", "jevDecisionId", "jevPriority"}


def _keys(obj, out=None) -> set[str]:
    out = set() if out is None else out
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(k)
            _keys(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _keys(v, out)
    return out


def _no_jev(payload) -> None:
    assert not (_keys(payload) & _JEV_KEYS)


def _write(repo: Path, rel: str, text: str) -> None:
    p = repo / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)


@pytest.fixture
def out(tmp_path):
    d = tmp_path / "audit-output" / "p4_manual_review"
    d.mkdir(parents=True)
    return d


def _decisions(out: Path) -> list[dict]:
    return jev.load_decisions(out.parent)


def _stub(fn):
    return jev.override_transport(StubTransport(fn))


# ── 4.1 lane selection (#3856) ──────────────────────────────────────────────

_FP = {"protocol": "Vault", "scope": {"contracts": ["Vault"]}, "ercsDetected": []}


def test_41_no_key_block_unchanged():
    block = lane_routing_block(_FP)
    assert "jev" not in block
    assert [x["lane"] for x in block["lanes"]] == ["business-logic"]


def test_41_model_adds_a_lane_never_removes(tmp_path, out):
    def fn(name, q, state):
        return 0.9 if name == "account-abstraction" else 0.1

    with _stub(fn):
        prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True,
                                         fingerprint=_FP)
    lr = prep.to_dict()["laneRouting"]
    lanes = {x["lane"]: x["because"] for x in lr["lanes"]}
    assert set(lanes) == {"business-logic", "account-abstraction"}
    assert lanes["account-abstraction"] == ['signal("model:account-abstraction")']
    assert lr["jev"]["heuristicValue"] == ["contracts"]
    assert jev.is_decision_id(lr["jev"]["lanes"]["account-abstraction"]["jevDecisionId"])
    assert any(d["consumer"].endswith("review-prep.json#laneRouting") for d in _decisions(out))


def test_41_key_names_select_nothing_even_with_model(tmp_path, out):
    # The #2363 fixture: empty schema fields whose key NAMES say spec/access/calls.
    fp = {"testScan": {"formalSpecs": [], "specialistModule": ""},
          "feeStructure": {}, "scope": {"contracts": []}}
    th = {"accessControl": {}, "externalCalls": [], "calls": []}
    with _stub(lambda n, q, s: 0.2):
        prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True,
                                         fingerprint=fp, threat_model=th)
    assert prep.laneRouting.lanes == []
    assert not any(v["added"] for v in prep.laneRouting.jev["lanes"].values())


# ── 4.2 guard kind (#3861) ──────────────────────────────────────────────────

_GUARDED = """pragma solidity ^0.8.0;
contract V {
    uint256 x;
    bool paused;
    address owner;
    modifier whenNotPaused() { require(!paused); _; }
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function setX(uint256 v) external whenNotPaused { x = v; }
    function own(uint256 v) external onlyOwner { x = v; }
}
"""


def _guard_fn(name, q, state):
    pause = "setX" in str(state.get("function", ""))
    if name == "guardKind":
        return "pause-only" if pause else "owner/role"
    return 0.9 if pause else 0.05


def test_42_no_key_auth_surface_unchanged(tmp_path, out):
    _write(tmp_path, "src/V.sol", _GUARDED)
    prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True)
    d = prep.to_dict()
    _no_jev(d)
    assert {e["function"]: e["modifiers"] for e in d["authSurface"]} == {
        "setX": ["whenNotPaused"], "own": ["onlyOwner"]}
    raw = json.loads((out / "raw" / "auth-surface.txt").read_text())
    _no_jev(raw)
    gaps = aggregate_coverage_gaps(review_prep=d)
    assert gaps.unguardedStateWriters == []
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_42_pause_only_is_not_owner_role(tmp_path, out):
    _write(tmp_path, "src/V.sol", _GUARDED)
    with _stub(_guard_fn):
        prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True)
    by = {e.function: e for e in prep.authSurface}
    assert by["setX"].guardKind == "pause-only"
    assert by["own"].guardKind == "owner/role"
    assert by["setX"].modifiers == ["whenNotPaused"]  # measured, kept
    assert by["setX"].jev["heuristicValue"] == "guarded"
    assert jev.is_decision_id(by["setX"].jev["guardKind"]["jevDecisionId"])


def test_42_shares_the_p1_access_decision(tmp_path, out):
    from audit_core.jev_questions import access_request

    _write(tmp_path, "src/V.sol", _GUARDED)
    stub = StubTransport(_guard_fn)
    with jev.override_transport(stub):
        run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True)
        n = len(stub.calls)
        with jev.session(out.parent, phase="p1") as s1:
            st, qs = access_request(tmp_path, "src/V.sol", "setX")
            s1.ask(st, qs, consumer="p1_fingerprinting/x.json#setX")
    assert len(stub.calls) == n  # the p4 answer is the p1 answer: one cached decision


# ── 4.3 work-queue order (#3864) ────────────────────────────────────────────

_SA = {"runs": [{"findings": [
    {"file": "src/A.sol", "line": 3, "severity": "high", "detector": "d1"},
    {"file": "src/B.sol", "line": 3, "severity": "high", "detector": "d1"},
]}]}
_AB = "contract {n} {{\n    uint x;\n    function f() external {{ x = 1; }}\n}}\n"


def test_43_no_key_order_is_lexicographic(tmp_path, out):
    for n in "AB":
        _write(tmp_path, f"src/{n}.sol", _AB.format(n=n))
    prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True,
                                     static_analysis=_SA)
    assert [x["entryPoint"] for x in prep.synthesisLeads] == ["src/A.sol:3", "src/B.sol:3"]
    _no_jev(prep.to_dict())


def test_43_score_reorders_and_keeps_heuristic_position(tmp_path, out):
    for n in "AB":
        _write(tmp_path, f"src/{n}.sol", _AB.format(n=n))

    def fn(name, q, state):
        lead = next(x for x in state["leads"] if x["id"] == name)
        return 4 if "B.sol" in lead["entryPoint"] else 0

    with _stub(fn):
        prep = run_automated_review_prep(tmp_path, output_dir=out, skip_tools=True,
                                         static_analysis=_SA)
    leads = prep.synthesisLeads
    assert [x["entryPoint"] for x in leads] == ["src/B.sol:3", "src/A.sol:3"]
    assert leads[0]["heuristicValue"] == 1 and leads[0]["jevPriority"] == "very-high"
    assert jev.is_decision_id(leads[0]["jevDecisionId"])
    assert leads[0]["finalPriority"] == leads[1]["finalPriority"]  # p3's value untouched
