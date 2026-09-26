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
    gaps = aggregate_coverage_gaps(review_prep=prep.to_dict())
    assert gaps.unguardedStateWriters == ["src/V.sol:setX"]
    assert gaps.jev["unguardedStateWriters"]["src/V.sol:setX"]["heuristicValue"] == "guarded"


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


# ── 4.4 attack objectives (#3873) ───────────────────────────────────────────

_PLAIN = """contract Plain {
    mapping(address => uint256) bal;
    function pay(address to, uint256 a) external { bal[to] += a; token.transfer(to, a); }
}
"""


def test_44_no_key_flips_to_all_true(tmp_path, out):
    _write(tmp_path, "src/Plain.sol", _PLAIN)
    ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True,
                                   attack_surface={"topRiskContracts": [{"name": "Plain"}]})
    assert all(i.relevant for i in ws.attackChecklist) and len(ws.attackChecklist) == 12
    _no_jev(ws.to_dict())


def test_44_model_yields_a_subset(tmp_path, out):
    _write(tmp_path, "src/Plain.sol", _PLAIN)

    def fn(name, q, state):
        if name in jev_review.OBJECTIVE_QUESTIONS:
            assert "transfer" in " ".join(state["fundMovingFunctions"])
            return 0.9 if name in ("steal-funds", "freeze-funds") else 0.1
        return None

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True,
                                       attack_surface={"topRiskContracts": [{"name": "Plain"}]})
    rel = {i.objectiveLabel for i in ws.attackChecklist if i.relevant}
    assert rel == {"steal-funds", "freeze-funds"}
    item = ws.attackChecklist[0]
    assert item.jev["relevant"]["heuristicValue"] is True
    assert jev.is_decision_id(item.jev["relevant"]["jevDecisionId"])


# ── 4.5 cluster coverage (#3877) ────────────────────────────────────────────

_TRIAGE = {"confirmedLeads": [{"title": "reentrancy in withdraw", "category": "reentrancy",
                               "file": "src/V.sol", "line": 3}]}
_TM = {"riskClusters": [{"name": "reentrancy-vault"}, {"name": "reentrancy-bridge"}]}


def test_45_no_key_keyword_covers_both():
    gaps = aggregate_coverage_gaps(triage=_TRIAGE, threat_model=_TM)
    assert gaps.untestedRiskClusters == []


def test_45_model_covers_only_the_addressed_cluster(tmp_path, out):
    _write(tmp_path, "src/V.sol", "contract V {\n    uint x;\n    function withdraw() external { x = 0; }\n}\n")

    def fn(name, q, state):
        if "cluster" in state:
            assert state["findings"][0]["function"].startswith("function withdraw")
            return 0.9 if state["cluster"]["name"] == "reentrancy-vault" else 0.1
        return None

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True,
                                       triage=_TRIAGE, threat_model=_TM)
    assert ws.coverageGaps.untestedRiskClusters == ["reentrancy-bridge"]
    rec = ws.coverageGaps.jev["riskClusters"]["reentrancy-bridge"]
    assert rec["heuristicValue"] is True and rec["covered"] is False
    assert jev.is_decision_id(rec["pairs"][0]["jevDecisionId"])


# ── 4.6 MEV (#3880) ─────────────────────────────────────────────────────────

_ROUTER = """contract R {
    function _check(uint256 d) internal view { require(block.timestamp <= d); }
    function swap(uint256 amt, uint256 minOut, uint256 d) external {
        _check(d);
        require(amt >= minOut);
        pool.swap(amt);
    }
}
"""


def test_46_no_key_reports_missing_deadline(tmp_path, out):
    _write(tmp_path, "src/R.sol", _ROUTER)
    ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    assert [(m.function, m.missingProtection) for m in ws.mevSurfaces] == [("swap", "deadline")]
    _no_jev(ws.to_dict())


def test_46_deadline_in_called_helper_is_not_missing(tmp_path, out):
    _write(tmp_path, "src/R.sol", _ROUTER)

    def fn(name, q, state):
        if name == "protection":
            return "slippage-and-deadline"
        return 0.9 if name == "sandwich" else (0.1 if name in ("frontrun", "backrun",
                                                                "oracleUpdate") else None)

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    assert ws.mevSurfaces == []


def test_46_model_row_keeps_heuristic(tmp_path, out):
    _write(tmp_path, "src/R.sol", _ROUTER)

    def fn(name, q, state):
        if name == "protection":
            return "none"
        return 0.9 if name == "sandwich" else 0.1 if name in ("frontrun", "backrun",
                                                              "oracleUpdate") else None

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    (m,) = ws.mevSurfaces
    assert m.missingProtection == "both" and m.jev["heuristicValue"] == "deadline"
    assert jev.is_decision_id(m.jev["protection"]["jevDecisionId"])


def test_46_apply_low_confidence_keeps_heuristic():
    stub = StubTransport(lambda n, q, s: {"type": "choice", "choice": "none", "confidence": 0.3,
                                          "probabilities": {"none": 0.3}}
                         if n == "protection" else 0.9)
    from audit_core.jev import Noul
    from audit_core.jev_questions import MEV_PROTECTION, MEV_VECTORS

    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {**{k: Noul(k) for k in MEV_VECTORS},
                                          "protection": MEV_PROTECTION})
    missing, rec = jev_review.apply_mev_answers("deadline", res.answers)
    assert missing == "deadline" and rec["protection"]["value"] == "unknown"


# ── 4.7 accounting role (#3882) ─────────────────────────────────────────────

_SHARES = """contract S {
    mapping(address => uint256) public _shares;
    function deposit(uint256 a) external { _shares[msg.sender] += a; }
    function withdraw(uint256 a) external { require(_shares[msg.sender] >= a); _shares[msg.sender] -= a; }
}
"""


def test_47_no_key_unlisted_name_gets_nothing(tmp_path, out):
    _write(tmp_path, "src/S.sol", _SHARES)
    ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    assert ws.accountingEquations == []


def test_47_unlisted_name_gets_role_and_stub(tmp_path, out):
    _write(tmp_path, "src/S.sol", _SHARES)

    def fn(name, q, state):
        if name == "v:_shares":
            assert any("function withdraw" in b for b in state["functions"])
            return "balance"
        return None

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    (eq,) = ws.accountingEquations
    (v,) = eq.variables
    assert (v.name, v.role) == ("_shares", "balance")
    assert v.jev["role"]["heuristicValue"] == "" and v.jev["role"]["applied"] is True
    assert "echidna_sum_of_balances_eq_totalSupply()" in eq.propertyStubs


def test_47_override_needs_the_higher_threshold():
    def ans(conf):
        stub = StubTransport(lambda n, q, s: {"type": "choice", "choice": "debt",
                                              "confidence": conf, "probabilities": {"debt": conf}})
        with jev.override_transport(stub):
            return jev.session(None).ask("s", {"r": jev_review.role_question("x")}).answers["r"]

    assert jev_review.apply_role_answer("totalAssets", ans(0.7))[0] == "totalAssets"
    assert jev_review.apply_role_answer("totalAssets", ans(0.9))[0] == "debt"
    assert jev_review.apply_role_answer("", ans(0.7))[0] == "debt"


# ── 4.8 cross-contract passes (#3889) ───────────────────────────────────────

_GA = {"callGraph": {"crossContractChains": [
    {"path": ["Router.route", "Helper.calc"], "contractsCrossed": ["Router", "Helper"]}]}}


def _pass1_repo(repo: Path) -> None:
    _write(repo, "src/Router.sol",
           "contract Router {\n    function route(uint256 amount) external {\n"
           "        token.transfer(msg.sender, amount);\n    }\n}\n")
    _write(repo, "src/Helper.sol",
           "contract Helper {\n    function calc(uint256 a) external pure returns (uint256) "
           "{ return a + 1; }\n}\n")


def test_48_no_key_helper_without_transfers_is_suspicious(tmp_path, out):
    _pass1_repo(tmp_path)
    ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True, graph_analysis=_GA)
    (flow,) = ws.crossContractAccounting.flows
    assert (flow.conservationStatus, flow.risk) == ("suspicious", "high")
    _no_jev(ws.to_dict())


def test_48_pass1_status_from_model(tmp_path, out):
    _pass1_repo(tmp_path)

    def fn(name, q, state):
        return {"status": "verified", "risk": 0}.get(name)

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True,
                                       graph_analysis=_GA)
    rep = ws.crossContractAccounting
    (flow,) = rep.flows
    assert (flow.conservationStatus, flow.risk) == ("verified", "low")
    assert flow.jev["conservationStatus"]["heuristicValue"] == "suspicious"
    assert rep.suspiciousFlows == 0


def _pass5_repo(repo: Path) -> dict:
    _write(repo, "src/Vault.sol",
           "contract Vault {\n    uint256 public totalAssets;\n"
           "    function onFlashLoan(uint256 a) external returns (bytes32) {\n"
           "        totalAssets += a;\n        uint256 seen = totalAssets;\n"
           "        return bytes32(seen);\n    }\n"
           "    function pull(uint256 a) external { token.transfer(msg.sender, a); }\n}\n")
    _write(repo, "src/Pool.sol",
           "contract Pool {\n    function lend(uint256 a) external { token.transfer(msg.sender, a); }\n}\n")
    return {"callGraph": {"crossContractChains": [
        {"path": ["Pool.lend", "Vault.onFlashLoan"], "contractsCrossed": ["Pool", "Vault"]}]}}


def test_48_pass5_read_after_update_is_suppressed(tmp_path, out):
    ga = _pass5_repo(tmp_path)
    base = run_semi_automated_review(tmp_path, skip_tools=True, graph_analysis=ga)
    assert [h.staleVariable for h in base.crossContractAccounting.callbackHazards] == ["totalAssets"]

    def fn(name, q, state):
        if name == "var:totalAssets":
            return 0.1
        return {"status": "verified", "risk": 0}.get(name)

    with _stub(fn):
        ws = run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True,
                                       graph_analysis=ga)
    rep = ws.crossContractAccounting
    assert rep.callbackHazards == []
    (sup,) = rep.jev["suppressedCallbackHazards"]
    assert sup["staleVariable"] == "totalAssets"
    assert sup["staleRead"]["heuristicValue"] is True


# ── 4.9 / 4.10 business logic (#3896, #3899) ────────────────────────────────

_BL = """contract V {
    address owner;
    uint256 x;
    uint256 cap;
    function _onlyOwner() internal view { require(msg.sender == owner); }
    function setFee(uint256 v) external { _onlyOwner(); x = v; }
    function mint(uint256 v) external { if (owner != address(0)) { x += v; } }
}
"""
_FLOWS = {"flowSpecs": [
    {"flow": "setFee", "preconditions": ["caller must be owner"]},
    {"flow": "mint", "preconditions": ["caller must be owner"]},
]}


def test_49_no_key_token_presence(tmp_path, out):
    _write(tmp_path, "src/V.sol", _BL)
    res = run_business_logic_review(None, threat_model=_FLOWS, repo=tmp_path, output_dir=out)
    st = {i["spec"]: i["status"] for i in res["items"]}
    assert st == {"setFee": "unenforced", "mint": "enforced"}
    _no_jev(res)


def test_49_model_follows_helper_and_rejects_bare_token(tmp_path, out):
    _write(tmp_path, "src/V.sol", _BL)

    def fn(name, q, state):
        return 0.9 if state.get("name") == "setFee" else 0.1

    with _stub(fn):
        res = run_business_logic_review(None, threat_model=_FLOWS, repo=tmp_path,
                                        output_dir=out)
    by = {i["spec"]: i for i in res["items"]}
    assert by["setFee"]["status"] == "enforced"
    assert by["mint"]["status"] == "unenforced"
    layer = by["mint"]["jev"]["layers"]["preconditions"]
    assert layer["heuristicValue"] is True and layer["items"][0]["enforced"] is False
    assert jev.is_decision_id(layer["items"][0]["jevDecisionId"])


_INV = {"accounting": [
    {"description": "x never exceeds cap", "related": ["V.mint"]},
    {"description": "fee only set by owner", "related": ["V.setFee"]},
    {"description": "orphan invariant", "related": []},
]}


def test_410_no_key_constant_status(tmp_path, out):
    _write(tmp_path, "src/V.sol", _BL)
    res = run_business_logic_review(_INV, repo=tmp_path, output_dir=out)
    assert {i["status"] for i in res["items"]} == {"unknown"}
    _no_jev(res)


def test_410_enforced_and_violated_differ(tmp_path, out):
    _write(tmp_path, "src/V.sol", _BL)

    def fn(name, q, state):
        if name == "status":
            return "violated" if "cap" in state["invariant"]["description"] else "enforced"
        return 3

    with _stub(fn):
        res = run_business_logic_review(_INV, repo=tmp_path, output_dir=out)
    by = {i["spec"]: i for i in res["items"]}
    assert by["x never exceeds cap"]["status"] == "violated"
    assert by["fee only set by owner"]["status"] == "enforced"
    assert by["orphan invariant"]["status"] == "unknown" and "jev" not in by["orphan invariant"]
    rec = by["x never exceeds cap"]["jev"]
    assert rec["status"]["heuristicValue"] == "unknown"
    assert by["x never exceeds cap"]["severity"] == "high"
    assert rec["severity"]["heuristicValue"] == "medium"


def test_410_low_confidence_stays_unknown(tmp_path, out):
    _write(tmp_path, "src/V.sol", _BL)

    def fn(name, q, state):
        if name == "status":
            return {"type": "choice", "choice": "violated", "confidence": 0.4,
                    "probabilities": {"violated": 0.4}}
        return 2

    with _stub(fn):
        res = run_business_logic_review(_INV, repo=tmp_path, output_dir=out)
    assert {i["status"] for i in res["items"]} == {"unknown"}


# ── 4.11 lifecycle (#3901) ──────────────────────────────────────────────────

_LC_SRC = """contract P {
    uint8 s;
    function close() external { s = 2; }
    function open() external { s = 1; }
    function mature() external { s = 3; }
}
"""
_ATK = {"lifecycle": [
    {"state": "Maturing", "entryFunctions": ["mature"], "exitFunctions": []},
    {"state": "Pending", "entryFunctions": ["open"], "exitFunctions": [], "terminal": True},
    {"state": "Ghost", "entryFunctions": ["nowhere"], "exitFunctions": []},
], "invariants": ["positions never stay locked", "fees accrue monotonically"]}


def test_411_no_key_unchanged(tmp_path, out):
    _write(tmp_path, "src/P.sol", _LC_SRC)
    res = run_lifecycle_review(_ATK, repo=tmp_path, output_dir=out)
    assert res == run_lifecycle_review(_ATK)
    by = {i["state"]: i for i in res["items"]}
    assert by["Maturing"]["hazard"] == "no-exit"
    _no_jev(res)


def test_411_model_fills_terminal_but_never_overrides_explicit(tmp_path, out):
    _write(tmp_path, "src/P.sol", _LC_SRC)

    def fn(name, q, state):
        maturing = state["state"] == "Maturing"
        return {"terminal": 0.9 if maturing else 0.05,
                "hazard": "terminal-state" if maturing else "no-exit",
                "severity": 0,
                "invariant": "i0"}.get(name)

    with _stub(fn):
        res = run_lifecycle_review(_ATK, repo=tmp_path, output_dir=out)
    by = {i["state"]: i for i in res["items"]}
    assert by["Maturing"]["hazard"] == "terminal-state"
    assert by["Maturing"]["jev"]["hazard"]["heuristicValue"] == "no-exit"
    assert by["Maturing"]["invariant"] == "positions never stay locked"
    # explicit terminal flag is measured, the model's no-exit cannot undo it
    assert by["Pending"]["hazard"] == "terminal-state"
    assert by["Pending"]["jev"]["terminal"]["heuristicValue"] is True
    # no transition body resolves: not asked, heuristic stands
    assert "jev" not in by["Ghost"] and by["Ghost"]["hazard"] == "no-exit"
    assert all(jev.is_decision_id(d["id"]) for d in _decisions(out))
