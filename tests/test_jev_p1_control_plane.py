"""Phase 1 Jev consumers, rows 1.6 to 1.8: the control-plane scan. (#3831, #3835, #3840)"""

from __future__ import annotations

from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from tests.test_jev_p1 import _decision_ids, _src_repo, _stub, _walk_ids

_CP = """pragma solidity ^0.8.0;
contract Vault {
    address public owner;
    address public keeper;
    uint256 public fee;
    uint256 public cap;
    bool paused;
    modifier onlyKeeper() { require(msg.sender == keeper); _; }
    modifier onlyOwner() { require(msg.sender == owner); _; }
    modifier whenNotPaused() { require(!paused); _; }
    constructor(address k) { owner = msg.sender; keeper = k; }
    function _requireAdmin() internal view { require(tx.origin == owner, "x"); }
    function setFee(uint256 f) external { _requireAdmin(); fee = f; }
    function setCap(uint256 c) external whenNotPaused { cap = c; }
    function setKeeper(address k) external onlyOwner { keeper = k; }
    function harvest() external onlyKeeper { fee = 0; }
    function rescueTokens(address t) external onlyOwner { cap = 0; }
}
"""


def _cp(repo: Path, out: Path | None, scope: dict | None = None):
    from audit_core.phases.p1_fingerprinting.control_plane_scan import run_control_plane_scan

    return run_control_plane_scan(repo, scope or {}, {}, {}, output_dir=out, skip_tools=True)


def _answers(name, q, state):
    fn = str(state.get("function", ""))
    if name == "unprivilegedReach":
        return 0.1 if "setFee" in fn else 0.9  # the helper guard is seen, pause is not
    if name == "guardKind":
        return "owner/role" if "setFee" in fn else "pause-only"
    if name == "holder":
        return "owner"
    if name == "trustLevel":
        if state.get("actor") == "owner":
            return "trusted"
        return {"type": "choice", "choice": "semi-trusted", "confidence": 0.3,
                "probabilities": {"semi-trusted": 0.3}}
    return None


def test_no_key_is_unchanged(tmp_path):
    repo = _src_repo(tmp_path, _CP)
    d = _cp(repo, tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    assert "jev" not in d and all("jev" not in a for a in d["actors"])
    keeper = next(a for a in d["actors"] if a["name"] == "keeper")
    # the modifier-table answer today: the rescue power lands on the wrong actor
    assert any(p.startswith("emergency fund movement") for p in keeper["powers"])
    assert not (tmp_path / "audit-output" / jev.DECISIONS_FILE).exists()


def test_access_noul_ranks_helper_guard_below_pause_only(tmp_path):
    repo = _src_repo(tmp_path, _CP)
    root = tmp_path / "audit-output"
    with _stub(_answers):
        d = _cp(repo, root / "p1_fingerprinting").to_dict()
    acc = d["jev"]["access"]
    assert acc["src/Vault.sol#setFee"]["reachableByAnyone"] is False
    assert acc["src/Vault.sol#setCap"]["reachableByAnyone"] is True
    assert acc["src/Vault.sol#setCap"]["guardKind"]["value"] == "pause-only"
    # nothing is dropped: both unprotected setters are still boundaries
    assert sum("unprotected setter" in b for b in d["trustBoundaries"]) == 2
    assert all(r["heuristicValue"] == "unguarded" for r in acc.values())
    assert set(_walk_ids(d)) <= _decision_ids(root)


def test_access_is_the_shared_4_2_decision(tmp_path):
    from audit_core import jev_questions as jq

    repo = _src_repo(tmp_path, _CP)
    root = tmp_path / "audit-output"
    with _stub(_answers):
        d = _cp(repo, root / "p1_fingerprinting").to_dict()
        with jev.session(root, phase="p4") as s4:
            st, qs = jq.access_request(repo, "src/Vault.sol", "setCap")
            p4 = s4.ask(st, qs, consumer="p4#x").answers["unprivilegedReach"].decisionId
    assert d["jev"]["access"]["src/Vault.sol#setCap"]["jevDecisionId"] == p4


def test_missing_auth_list_is_ranked_not_filtered(tmp_path):
    text = _CP.replace(
        "function harvest()",
        "mapping(address => bool) public isMinter;\n"
        "    function addMinter(address m) external { isMinter[m] = true; }\n"
        "    function addVault(address m) external { _requireAdmin(); isMinter[m] = true; }\n"
        "    function harvest()")
    repo = _src_repo(tmp_path, text)
    keyless = _cp(repo, tmp_path / "a" / "p1_fingerprinting").missingAuthFunctions

    def ans(name, q, state):
        if name == "unprivilegedReach":
            return 0.1 if "addMinter" in str(state.get("function", "")) else 0.9
        return _answers(name, q, state)

    with _stub(ans):
        r = _cp(repo, tmp_path / "b" / "p1_fingerprinting")
    assert sorted(r.missingAuthFunctions) == sorted(keyless)
    assert r.missingAuthFunctions[-1] == "addMinter"


def test_power_moves_to_answered_actor_from_closed_vocabulary(tmp_path):
    repo = _src_repo(tmp_path, _CP)
    with _stub(_answers):
        d = _cp(repo, tmp_path / "audit-output" / "p1_fingerprinting").to_dict()
    names = {a["name"] for a in d["actors"]}
    owner = next(a for a in d["actors"] if a["name"] == "owner")
    keeper = next(a for a in d["actors"] if a["name"] == "keeper")
    rescue = "emergency fund movement: rescuetokens"
    assert rescue in owner["powers"] and rescue not in keeper["powers"]
    assert owner["jev"]["powers"][rescue]["heuristicValue"] == "keeper"
    assert "_rescuer" not in names and "anyone" not in names


def test_power_question_vocabulary_is_closed(tmp_path):
    repo = _src_repo(tmp_path, _CP)
    stub = StubTransport(_answers)
    with jev.override_transport(stub):
        _cp(repo, tmp_path / "o" / "p1_fingerprinting")
    opts = {tuple(c["questions"]["holder"]["criteria"]) for c in stub.calls
            if "holder" in c["questions"]}
    assert opts == {("keeper", "owner", "anyone", "unknown")}


def test_unsure_power_stays_and_is_a_coverage_limitation(tmp_path):
    repo = _src_repo(tmp_path, _CP)

    def ans(name, q, state):
        if name == "holder":
            return {"type": "choice", "choice": "owner", "confidence": 0.3,
                    "probabilities": {"owner": 0.3}}
        return _answers(name, q, state)

    with _stub(ans):
        d = _cp(repo, tmp_path / "o" / "p1_fingerprinting").to_dict()
    keeper = next(a for a in d["actors"] if a["name"] == "keeper")
    assert "harvest (src/Vault.sol)" in keeper["powers"]
    assert keeper["jev"]["powers"]["harvest (src/Vault.sol)"]["value"] == "unknown"
    assert "could not attribute" in d["coverageLimitation"]


def test_rescuer_placeholder_is_removed_when_the_power_moves():
    from audit_core.jev import JevAnswer
    from audit_core.models import Actor
    from audit_core.phases.p1_fingerprinting.control_plane_jev import apply_power_answers

    power = "emergency fund movement: rescue"
    actors = [Actor(name="owner", type="modifier-discovered"),
              Actor(name="_rescuer", type="emergency-discovered", powers=[power])]
    a = JevAnswer("holder", "choice", "owner", 0.9, {"owner": 0.9}, 0.9, "m", "d",
                  "JEV-00000000000a")
    out, unsettled = apply_power_answers(actors, [("_rescuer", power, "A.sol", "rescue")], [a])
    assert [x.name for x in out] == ["owner"] and out[0].powers == [power]
    assert not unsettled


def test_trust_level_filled_low_confidence_blank_intake_kept(tmp_path):
    repo = _src_repo(tmp_path, _CP)
    scope = {"actors": [{"name": "guardian", "trustLevel": "trusted"}]}
    with _stub(_answers):
        d = _cp(repo, tmp_path / "audit-output" / "p1_fingerprinting", scope).to_dict()
    by = {a["name"]: a for a in d["actors"]}
    assert by["owner"]["trustLevel"] == "trusted"
    assert by["owner"]["jev"]["trustLevel"]["jevDecisionId"]
    assert by["keeper"]["trustLevel"] == ""
    assert by["keeper"]["jev"]["trustLevel"]["value"] == "unknown"
    assert by["guardian"]["trustLevel"] == "trusted"
    assert "trustLevel" not in by["guardian"].get("jev", {})
