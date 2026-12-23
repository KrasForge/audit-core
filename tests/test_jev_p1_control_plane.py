"""Phase 1 consumers of the typed-decision model (#3713): the control plane.

Rows 1.6 (which actor holds a power), 1.7 (actor trust level) and 1.8 (is a
listed function reachable by an unprivileged caller), all in
``control_plane_scan``. Stub transport and fixtures: ``tests/jev_p1_stub.py``.
"""

from __future__ import annotations

import pytest

from tests.jev_p1_stub import (  # noqa: F401 - fixtures are used by name
    _clean,
    _decision_ids,
    _has_jev,
    _p1,
    _write,
    keyed,
    keyless,
)

# `_requireOwner` is deliberately not `view`: the scan resolves view/pure guard
# helpers itself, so only a helper it cannot prove leaves `setFeeTo` listed.
_VAULT = {
    "src/V.sol": (
        "pragma solidity ^0.8.0;\n"
        "contract V {\n"
        "  address owner; address guardian; uint fee; address feeTo;\n"
        "  mapping(address => bool) public isMinter;\n"
        "  modifier onlyOwner() { require(msg.sender == owner); _; }\n"
        "  modifier onlyGuardian() { require(msg.sender == guardian); _; }\n"
        "  function _requireOwner() internal { if (msg.sender != owner) revert(); }\n"
        "  constructor(address g) { owner = msg.sender; guardian = g; }\n"
        "  function setFee(uint f) external onlyOwner { fee = f; }\n"
        "  function transferOwnership(address o) external onlyOwner { owner = o; }\n"
        "  function setGuardian(address g) external onlyOwner { guardian = g; }\n"
        "  function emergencyWithdraw(address to) external onlyGuardian {"
        " payable(to).transfer(address(this).balance); }\n"
        "  function setFeeTo(address t) external { _requireOwner(); feeTo = t; }\n"
        "  function setPauseFlag(bool b) external whenNotPaused { fee = b ? 1 : 0; }\n"
        "  function addMinter(address m) external { isMinter[m] = true; }\n"
        "}\n"),
}


def _actors(tmp_path, repo, scope=None):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import run_control_plane_scan

    return run_control_plane_scan(repo, scope or {}, {}, {}, output_dir=_p1(tmp_path),
                                  skip_tools=True).to_dict()


def _by_name(actors: dict) -> dict:
    return {a["name"]: a for a in actors["actors"]}


@pytest.mark.usefixtures("keyless")
def test_control_plane_keyless_is_unchanged(tmp_path):
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    assert not _has_jev(out)
    actors = _by_name(out)
    # Today's table: the rescue power goes to the first non-scope actor.
    assert any(p.startswith("emergency fund movement") for p in actors["owner"]["powers"])
    assert actors["owner"]["trustLevel"] == ""
    assert "addMinter" in out["missingAuthFunctions"]
    assert any("setFeeTo" in b for b in out["trustBoundaries"])


# ── 1.6 which actor holds each power (#3831) ────────────────────────────────


def _holder_rule(holders: dict[str, tuple[str, float]]):
    def rule(name, q, state):
        if name == "holder":
            return holders.get(state.get("name"), ("unknown", 0.9))
        return None
    return rule


def test_1_6_rescue_power_goes_to_the_actor_the_body_names(tmp_path, monkeypatch):
    keyed(monkeypatch, _holder_rule({
        "emergencyWithdraw": ("guardian", 0.92),
        "setFee": ("owner", 0.9), "transferOwnership": ("owner", 0.9),
        "setGuardian": ("owner", 0.9)}))
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    actors = _by_name(out)
    rescue = [p for p in actors["guardian"]["powers"] if p.startswith("emergency fund movement")]
    assert rescue, "the rescue power moved to the guardian"
    assert not any(p.startswith("emergency fund movement") for p in actors["owner"]["powers"])
    rec = actors["guardian"]["jev"]["powers"][rescue[0]]["emergencyWithdraw"]
    assert rec["heuristicValue"] == "owner"
    assert rec["decisionId"] in _decision_ids(tmp_path / "out")
    # The vocabulary is closed: no actor name outside the discovered set.
    assert set(actors) <= {"owner", "guardian", "_pauser"}


def test_1_6_unsure_holder_keeps_the_table_and_is_noted(tmp_path, monkeypatch):
    keyed(monkeypatch, _holder_rule({"setFee": ("guardian", 0.4)}))
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    actors = _by_name(out)
    assert "setFee (src/V.sol)" in actors["owner"]["powers"]
    assert "setFee (src/V.sol)" in out["coverageLimitation"]


def test_1_6_scope_defined_actor_is_never_clobbered(tmp_path, monkeypatch):
    stub = keyed(monkeypatch, _holder_rule({}))
    scope = {"actors": [{"name": "Treasurer", "powers": ["sweep (src/V.sol)"]}]}
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT), scope)
    assert _by_name(out)["treasurer"]["powers"] == ["sweep (src/V.sol)"]
    assert all(c[0].get("name") != "sweep" for c in stub.calls)


# ── 1.7 actor trustLevel (#3835) ────────────────────────────────────────────


def _trust_rule(levels: dict[str, tuple[str, float]]):
    def rule(name, q, state):
        if name == "trustLevel":
            return levels.get(state.get("actor"), ("unknown", 0.9))
        return None
    return rule


def test_1_7_trust_level_filled_with_a_decision_id(tmp_path, monkeypatch):
    stub = keyed(monkeypatch, _trust_rule({"owner": ("trusted", 0.85),
                                           "guardian": ("semi-trusted", 0.5)}))
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    actors = _by_name(out)
    assert actors["owner"]["trustLevel"] == "trusted"
    assert actors["owner"]["jev"]["trustLevel"]["decisionId"] in _decision_ids(tmp_path / "out")
    assert actors["owner"]["jev"]["trustLevel"]["heuristicValue"] == ""
    # Unsure: blank stays blank, never the most probable level.
    assert actors["guardian"]["trustLevel"] == ""
    # The granting path is part of the state the question is asked about.
    owner_state = next(c[0] for c in stub.calls
                       if "trustLevel" in c[1] and c[0]["actor"] == "owner")
    assert "src/V.sol:transferOwnership" in owner_state["grantingFunctions"]
    assert "src/V.sol:constructor" in owner_state["grantingFunctions"]


def test_1_7_intake_set_trust_level_is_unchanged(tmp_path, monkeypatch):
    stub = keyed(monkeypatch, _trust_rule({"owner": ("untrusted", 0.95)}))
    scope = {"actors": [{"name": "owner", "trustLevel": "trusted"}]}
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT), scope)
    assert _by_name(out)["owner"]["trustLevel"] == "trusted"
    assert not any("trustLevel" in c[1] and c[0]["actor"] == "owner" for c in stub.calls)


# ── 1.8 reachable by an unprivileged caller (#3840) ─────────────────────────


def _reach_rule(probs: dict[str, float]):
    def rule(name, q, state):
        if name == "reachable":
            return probs.get(state.get("name"), 0.5)
        return None
    return rule


def test_1_8_listed_functions_carry_probability_and_stay_listed(tmp_path, monkeypatch):
    from audit_core import jev

    stub = keyed(monkeypatch, _reach_rule({"setFeeTo": 0.1, "setPauseFlag": 0.9,
                                           "addMinter": 0.95}))
    out = _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    setters = out["jev"]["unprotectedSetters"]
    # A helper-call guard is not listed as unprotected above the bar...
    assert setters["setFeeTo (src/V.sol)"]["probability"] < jev.NOUL_YES
    # ...and a pause-only modifier is.
    assert setters["setPauseFlag (src/V.sol)"]["probability"] >= jev.NOUL_YES
    # Nothing is dropped from either list by the answer.
    assert any("setFeeTo" in b for b in out["trustBoundaries"])
    assert out["missingAuthFunctions"] == ["addMinter"]
    rec = out["jev"]["missingAuthFunctions"]["addMinter"]
    assert rec["heuristicValue"] == "unguarded" and rec["file"] == "src/V.sol"
    assert rec["decisionId"] in _decision_ids(tmp_path / "out")
    # The guard helper's body and the pause modifier's body are in the state.
    states = {c[0]["name"]: c[0] for c in stub.calls if "reachable" in c[1]}
    assert "_requireOwner" in states["setFeeTo"]["guards"]
    assert "modifier whenNotPaused" not in states["setPauseFlag"]["guards"]  # not declared here


def test_1_8_consumer_names_the_listing_rows_2_9_and_4_2_read(tmp_path, monkeypatch):
    import json

    from audit_core import jev

    keyed(monkeypatch, _reach_rule({}))
    _actors(tmp_path, _write(tmp_path / "repo", _VAULT))
    data = json.loads((tmp_path / "out" / jev.DECISIONS_FILE).read_text())
    consumers = {d["consumer"] for d in data["decisions"] if d["name"] == "reachable"}
    assert "p1_fingerprinting/actors.json#missingAuthFunctions.addMinter" in consumers
