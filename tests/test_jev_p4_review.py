"""Phase 4 typed-decision consumers, rows 4.1 to 4.11 (#3716).

Each test pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called
and by comparing against the output before the model existed; (b) with a stub
transport the documented effect appears, and only that effect; (c) the issue's
own acceptance bullets. No test validates a stage by an expected finding
appearing: the stub decides every answer, so what is under test is where an
answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core import jev, jev_questions, jev_state
from audit_core.models import AccountingEquation, AccountingVar

# ── stub transport ─────────────────────────────────────────────────────────


class Stub:
    """A transport whose answer per question name is set by the test.

    ``answers[name]`` is a value or ``callable(state, wire_question) -> value``:
    a float for a Noul (the probability), a label or ``(label, confidence)``
    for a Choice, a float level for a Score. ``default`` answers any name not
    listed (``None`` gives a 0.5 Noul, the first Choice label, Score level 0).
    """

    def __init__(self, answers: dict | None = None, default=None) -> None:
        self.answers = answers or {}
        self.default = default
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        out = {}
        for name, q in questions.items():
            spec = self.answers.get(name, self.default)
            if callable(spec):
                spec = spec(state, q)
            if q["type"] == "noul":
                out[name] = {"type": "noul", "noul": 0.5 if spec is None else float(spec)}
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label, conf = (labels[0], 0.9) if spec is None else (
                    spec if isinstance(spec, tuple) else (str(spec), 0.9))
                probs = {lab: (conf if lab == label else (1 - conf) / max(1, len(labels) - 1))
                         for lab in labels}
                out[name] = {"type": "choice", "choice": label, "confidence": conf,
                             "probabilities": probs}
            else:
                n = len(q["criteria"])
                level = 0.0 if spec is None else float(spec)
                top = min(n - 1, max(0, round(level)))
                probs = {str(i): (0.8 if i == top else 0.2 / max(1, n - 1)) for i in range(n)}
                out[name] = {"type": "score", "score": level, "confidence": 0.8,
                             "probabilities": probs}
        return {"model": "jev-test-1", "usage": {}, "answers": out}


@pytest.fixture(autouse=True)
def _reset():
    jev_state.reset_memo()
    jev_questions.reset_index()
    yield
    jev.set_transport(None)
    jev_state.reset_memo()
    jev_questions.reset_index()


@pytest.fixture
def keyless(monkeypatch):
    """No key, and a transport that fails the test if anything reaches it."""
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)

    def boom(*a, **k):
        raise AssertionError("the transport must not be called without a key")

    jev.set_transport(boom)
    return boom


@pytest.fixture
def stub(monkeypatch):
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    s = Stub()
    jev.set_transport(s)
    return s


def _keyed(monkeypatch, s: Stub) -> Stub:
    monkeypatch.setenv(jev.API_KEY_ENV, "test-key")
    jev.set_transport(s)
    jev_state.reset_memo()
    return s


def _out(tmp_path: Path) -> Path:
    p = tmp_path / "audit" / "p4_manual_review"
    p.mkdir(parents=True, exist_ok=True)
    return p


def _decisions(out: Path) -> dict[str, dict]:
    path = jev.audit_root(out) / "jev-decisions.json"
    data = json.loads(path.read_text())
    return {d["id"]: d for d in data["decisions"]}


def _ids_resolve(artifact, out: Path, *, carried: frozenset[str] = frozenset()) -> None:
    recs = _decisions(out)
    if isinstance(artifact, list) and artifact and all(
            isinstance(a, dict) and "decisionId" not in a for a in artifact):
        # a list of bare `jev` objects: wrap each so the walker sees the key
        artifact = [{"jev": a} for a in artifact]
    ids = list(jev.decision_ids_in(artifact))
    assert ids, "the keyed artifact carries no decision id"
    for path, did in ids:
        assert did in recs or did in carried, (path, did)


def _keys(obj) -> set[str]:
    out: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            out.add(k)
            out |= _keys(v)
    elif isinstance(obj, list):
        for v in obj:
            out |= _keys(v)
    return out


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    return path


# ── 4.1 review lanes per target (#3856) ────────────────────────────────────

from audit_core.review_routing import lane_routing_block  # noqa: E402

_GOLDEN = Path(__file__).resolve().parent.parent / "src" / "audit_core" / "json"


def _fp() -> dict:
    from audit_core.models import Fingerprint

    fp = Fingerprint()
    fp.scope.contracts = ["Vault.sol"]
    fp.ercsDetected = ["ERC20"]
    fp.category = "lending"
    return fp.to_dict()


def test_4_1_keyless_block_is_unchanged(keyless, tmp_path):
    out = _out(tmp_path)
    assert lane_routing_block(_fp(), output_dir=out) == lane_routing_block(_fp())
    assert "jev" not in lane_routing_block(_fp(), output_dir=out)
    assert not (out.parent / "jev-decisions.json").exists()


def test_4_1_confident_lane_answer_adds_its_lane_and_keeps_the_heuristic(monkeypatch, tmp_path):
    out = _out(tmp_path)
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    off = lane_routing_block(_fp())
    s = _keyed(monkeypatch, Stub({"oracle-pricing": 0.9, "cross-chain": 0.5}, default=0.1))
    on = lane_routing_block(_fp(), output_dir=out)
    assert len(s.calls) == 1 and len(s.calls[0][1]) == 10  # ten Nouls, one request
    lanes = {e["lane"]: e["because"] for e in on["lanes"]}
    # the why-provenance names the model as the reason the lane runs
    assert lanes["oracle-pricing"] == ['signal("model:oracle-pricing")']
    assert "cross-chain" not in lanes  # an unsure answer adds nothing
    # Every lane the distiller selected is still selected, and its signals are
    # kept beside the model's as heuristicValue.
    assert {e["lane"] for e in off["lanes"]} <= set(lanes)
    assert on["jev"]["heuristicValue"] == off["signals"]
    assert on["jev"]["lanes"]["oracle-pricing"]["heuristicValue"] is False
    _ids_resolve(on, out)


def test_4_1_a_no_answer_never_removes_a_heuristic_lane(monkeypatch, tmp_path):
    out = _out(tmp_path)
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    off = lane_routing_block(_fp())
    _keyed(monkeypatch, Stub(default=0.0))
    on = lane_routing_block(_fp(), output_dir=out)
    assert on["lanes"] == off["lanes"] and on["signals"] == off["signals"]


def test_4_1_golden_template_key_names_select_no_lane(monkeypatch, tmp_path):
    """#2363 with the model on: field names are never in the state, so no lane
    can be selected from a key name."""
    fp = json.loads((_GOLDEN / "p1_fingerprinting" / "fingerprint.json").read_text())
    th = json.loads((_GOLDEN / "p2_threat_modeling" / "threat-model.json").read_text())
    s = _keyed(monkeypatch, Stub(default=0.1))
    block = lane_routing_block(fp, th, output_dir=_out(tmp_path))
    assert block["lanes"] == []
    for state, _q, _m in s.calls:
        text = json.dumps(state)
        for key_name in ("formalSpecs", "specialistModule", "accessControl", "externalCalls"):
            assert key_name not in text


# ── 4.2 guarded, and by what (#3861) ───────────────────────────────────────

PAUSABLE = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;
contract P {
    bool public p;
    address public owner;
    uint256 public x;
    modifier whenNotPaused() { require(!p, "paused"); _; }
    modifier onlyOwner() { require(msg.sender == owner, "owner"); _; }
    function poke(uint256 v) external whenNotPaused { x = v; }
    function setOwner(address o) external onlyOwner { owner = o; }
}
"""


def _prep(repo: Path, out: Path, **kw):
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        run_automated_review_prep,
    )

    return run_automated_review_prep(repo, output_dir=out, skip_tools=True, **kw)


def _guard_by_function(state, q):
    return "pause-only" if "whenNotPaused" in state.get("function", "") else "owner/role"


def test_4_2_keyless_auth_surface_and_raw_dump_are_unchanged(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "P.sol", PAUSABLE)
    out = _out(tmp_path)
    prep = _prep(repo, out).to_dict()
    assert "jev" not in _keys(prep["authSurface"])
    raw = json.loads((out / "raw" / "auth-surface.json").read_text()) \
        if (out / "raw" / "auth-surface.json").exists() else None
    if raw is not None:
        assert all("jev" not in row for row in raw)


def test_4_2_whenNotPaused_only_is_pause_only_and_flagged_unguarded(monkeypatch, tmp_path):
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        aggregate_coverage_gaps,
    )

    repo = tmp_path / "repo"
    _write(repo / "src" / "P.sol", PAUSABLE)
    out = _out(tmp_path)
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    off_gaps = aggregate_coverage_gaps(review_prep=_prep(repo, out).to_dict())
    _keyed(monkeypatch, Stub({"guardKind": _guard_by_function, "reachable": 0.9}))
    prep = _prep(repo, out)
    rows = {e.function: e for e in prep.authSurface}
    # #2456 / #2457: the pause-only function is no longer read as owner/role.
    assert rows["poke"].jev["guardKind"]["label"] == "pause-only"
    assert rows["poke"].jev["guardKind"]["heuristicValue"] == "owner/role"
    assert rows["setOwner"].jev["guardKind"]["label"] == "owner/role"
    # the modifiers the extractor read are untouched
    assert rows["poke"].modifiers == ["whenNotPaused"]
    assert rows["poke"].jev["reachable"]["state"] == "yes"
    gaps = aggregate_coverage_gaps(review_prep=prep.to_dict())
    assert "src/P.sol:poke" in gaps.unguardedStateWriters
    assert "src/P.sol:poke" not in off_gaps.unguardedStateWriters
    assert "src/P.sol:setOwner" not in gaps.unguardedStateWriters
    assert set(off_gaps.unguardedStateWriters) <= set(gaps.unguardedStateWriters)
    _ids_resolve(prep.to_dict(), out)


def test_4_2_reuses_p1_reach_answer_instead_of_asking(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "P.sol", PAUSABLE)
    out = _out(tmp_path)
    p1 = out.parent / "p1_fingerprinting"
    p1.mkdir(parents=True)
    rec = {"decisionId": "JEV-p1reach", "primitive": "noul", "answer": 0.95,
           "probability": 0.95, "heuristicValue": "unguarded", "file": "src/P.sol"}
    (p1 / "actors.json").write_text(json.dumps({"jev": {"missingAuthFunctions": {"poke": rec}}}))
    s = _keyed(monkeypatch, Stub({"guardKind": _guard_by_function}))
    prep = _prep(repo, out)
    poke = next(e for e in prep.authSurface if e.function == "poke")
    assert poke.jev["reachable"]["decisionId"] == "JEV-p1reach"
    asked = [set(q) for st, q, _m in s.calls if st.get("name") == "poke"]
    assert asked == [{"guardKind"}]


# ── 4.3 work-queue order (#3864) ───────────────────────────────────────────

LEAD_SRC = """pragma solidity ^0.8.0;
contract {name} {{
    uint256 public v;
    function f(uint256 a) external {{ v = a; }}
    function g(uint256 a) external {{ v = a + 1; }}
}}
"""


def _sa() -> dict:
    return {"runs": [{"findings": [
        {"file": "src/A.sol", "line": 4, "severity": "high", "detector": "d1"},
        {"file": "src/A.sol", "line": 5, "severity": "high", "detector": "d1"},
        {"file": "src/B.sol", "line": 4, "severity": "high", "detector": "d1"},
    ]}]}


def _lead_repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    _write(repo / "src" / "A.sol", LEAD_SRC.format(name="A"))
    _write(repo / "src" / "B.sol", LEAD_SRC.format(name="B"))
    return repo


def test_4_3_keyless_queue_order_is_byte_identical(keyless, tmp_path):
    from audit_core.phases.p4_manual_review.automated_review_prep import (
        leads_from_static_analysis,
    )

    repo = _lead_repo(tmp_path)
    prep = _prep(repo, _out(tmp_path), static_analysis=_sa())
    expected = leads_from_static_analysis(_sa())
    for e in expected:
        e["forkChanged"] = False
    assert prep.synthesisLeads == expected


def test_4_3_score_reorders_leads_one_request_per_file(monkeypatch, tmp_path):
    repo = _lead_repo(tmp_path)
    out = _out(tmp_path)
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    before = [lead["entryPoint"] for lead in _prep(repo, out, static_analysis=_sa()).synthesisLeads]
    assert before == ["src/A.sol:4", "src/A.sol:5", "src/B.sol:4"]
    s = _keyed(monkeypatch, Stub({"lead_0": 0.0, "lead_1": 2.0, "lead_2": 4.0}))
    prep = _prep(repo, out, static_analysis=_sa())
    assert [lead["entryPoint"] for lead in prep.synthesisLeads] == \
        ["src/B.sol:4", "src/A.sol:5", "src/A.sol:4"]
    assert len([c for c in s.calls if "leads" in c[0]]) == 2  # A and B
    b = prep.synthesisLeads[0]
    assert b["jev"]["reviewScore"]["heuristicValue"] == 2  # its lexicographic slot
    assert b["finalPriority"] == 41  # the rebuilt priority is untouched
    _ids_resolve(prep.to_dict(), out)


# ── 4.4 attack objectives per contract (#3873) ─────────────────────────────

PLAIN = """pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint256) external returns (bool); }
contract Plain {
    IERC20 public token;
    mapping(address => uint256) public owed;
    function pay(address to) external { uint256 a = owed[to]; owed[to] = 0; token.transfer(to, a); }
}
"""


def _checklist(repo, out, tm=None):
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        generate_attack_checklist,
    )

    return generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Plain"}]},
        threat_model=tm, repo=repo, output_dir=out)


def test_4_4_keyless_unrecognised_contract_gets_every_objective(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Plain.sol", PLAIN)
    rows = _checklist(repo, _out(tmp_path))
    assert all(r.relevant for r in rows) and all(not r.jev for r in rows)


def test_4_4_no_keyword_contract_gets_a_subset_not_all_twelve(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Plain.sol", PLAIN)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"obj_1": 0.9, "obj_2": 0.5}, default=0.1))
    rows = _checklist(repo, out)
    assert len(s.calls) == 1 and len(s.calls[0][1]) == 12
    assert "pay" in s.calls[0][0]["fundMovingFunctions"]
    relevant = {r.objective for r in rows if r.relevant}
    assert relevant == {1, 2}  # 1 is a yes, 2 is unsure so stays; the rest are confident no
    assert rows[0].jev["relevant"]["heuristicValue"] is True
    _ids_resolve([r.jev for r in rows], out)


def test_4_4_keyword_objectives_are_never_dropped(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Plain.sol", PLAIN)
    tm = {"riskClusters": [{"name": "reentrancy", "contracts": ["Plain"]}]}
    _keyed(monkeypatch, Stub({"obj_8": 0.9}, default=0.0))
    relevant = {r.objective for r in _checklist(repo, _out(tmp_path), tm) if r.relevant}
    assert relevant == {1, 2, 7, 8}


# ── 4.5 cluster covered by a finding (#3877) ───────────────────────────────

_TRIAGE = {"suspicious": [{"detector": "reentrancy-eth", "category": "reentrancy",
                           "title": "reentrancy in withdraw", "file": "src/V.sol", "line": 3}]}
_TM = {"riskClusters": [{"name": "reentrancy in withdraw"}, {"name": "reentrancy in deposit"}]}


def _gaps(repo=None, out=None, triage=_TRIAGE, tm=_TM):
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        aggregate_coverage_gaps,
    )

    return aggregate_coverage_gaps(triage=triage, threat_model=tm, repo=repo, output_dir=out)


def _by_cluster(state, q):
    return 0.9 if "cluster 'reentrancy in withdraw'" in q["instructions"] else 0.1


def test_4_5_keyless_both_keyword_clusters_read_covered(keyless, tmp_path):
    g = _gaps(tmp_path, _out(tmp_path))
    assert g.untestedRiskClusters == [] and not g.jev


def test_4_5_shared_keyword_no_longer_covers_both_clusters(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "V.sol", "contract V {\n  uint x;\n  function withdraw() external { x = 0; }\n}\n")
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub(default=_by_cluster))
    g = _gaps(repo, out)
    assert g.untestedRiskClusters == ["reentrancy in deposit"]
    assert len(s.calls) == 2  # one request per cluster, all its pairs in it
    cov = g.jev["clusterCoverage"]
    assert cov["reentrancy in deposit"]["covered"] is False
    assert cov["reentrancy in withdraw"]["heuristicValue"] is True
    _ids_resolve({"coverageGaps": {"jev": g.jev}}, out)


def test_4_5_explicit_cross_reference_is_not_asked(monkeypatch, tmp_path):
    triage = {"confirmedLeads": [{"detector": "x", "matchesRiskCluster": "oracle-manipulation"}]}
    s = _keyed(monkeypatch, Stub(default=0.0))
    g = _gaps(None, _out(tmp_path), triage=triage,
              tm={"riskClusters": [{"name": "oracle-manipulation"}]})
    assert g.untestedRiskClusters == [] and s.calls == []


# ── 4.6 MEV surfaces and the missing protection (#3880) ────────────────────

ROUTER = """pragma solidity ^0.8.0;
contract Router {
    uint256 public reserve;
    function swap(uint256 amountIn, uint256 minOut, uint256 expiry) external {
        _checkExpiry(expiry);
        uint256 out = amountIn / 2;
        require(out >= minOut, "slippage");
        reserve += amountIn;
    }
    function rebalance(uint256 amt) external { reserve = amt; }
    function _checkExpiry(uint256 t) internal view { require(block.timestamp <= t, "expired"); }
}
"""

_VF = {"jev": {"functions": {"src/Router.sol:rebalance": {"mev": {
    "sandwich": {"decisionId": "JEV-p1mev", "primitive": "noul", "answer": 0.92,
                 "probability": 0.92, "heuristicValue": False}}}}}}


def _mev(repo, out, vf=None):
    from audit_core.phases.p4_manual_review.semi_automated_review import detect_mev_surfaces

    return detect_mev_surfaces(repo, value_flow=vf, output_dir=out)


def test_4_6_keyless_surfaces_are_unchanged(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Router.sol", ROUTER)
    rows = _mev(repo, _out(tmp_path), _VF)
    assert [(r.function, r.missingProtection) for r in rows] == [("swap", "deadline")]
    assert not rows[0].jev


def test_4_6_deadline_in_a_called_helper_is_not_missing(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Router.sol", ROUTER)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"missingProtection": lambda st, q:
                                  "none" if "_checkExpiry" in st.get("calledFunctions", {})
                                  else "both"}))
    rows = {r.function: r for r in _mev(repo, out, _VF)}
    swap = rows["swap"]
    assert swap.missingProtection == "none"
    assert swap.jev["missingProtection"]["heuristicValue"] == "deadline"
    assert any("_checkExpiry" in st.get("calledFunctions", {}) for st, _q, _m in s.calls)
    # p1's confident sandwich answer adds the surface the verbs missed
    reb = rows["rebalance"]
    assert reb.missingProtection == "both"
    assert reb.jev["mevVectors"]["sandwich"]["decisionId"] == "JEV-p1mev"
    _ids_resolve([r.jev for r in rows.values()], out, carried=frozenset({"JEV-p1mev"}))


def test_4_6_unsure_answer_keeps_the_window_verdict(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Router.sol", ROUTER)
    _keyed(monkeypatch, Stub({"missingProtection": ("none", 0.4)}))
    rows = _mev(repo, _out(tmp_path), None)
    assert [(r.function, r.missingProtection) for r in rows] == [("swap", "deadline")]


# ── 4.7 accounting-variable role (#3882) ───────────────────────────────────

SHARES = """pragma solidity ^0.8.0;
contract Vault {
    mapping(address => uint256) internal _shares;
    address public owner;
    function deposit(uint256 a) external { _shares[msg.sender] += a; }
    function withdraw(uint256 a) external { require(_shares[msg.sender] >= a); _shares[msg.sender] -= a; }
}
"""


def _eqs(repo, out):
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        extract_accounting_equations,
    )

    return extract_accounting_equations(repo, output_dir=out)


def test_4_7_keyless_unlisted_name_gets_no_role(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", SHARES)
    eqs = _eqs(repo, _out(tmp_path))
    assert all(v.name != "_shares" for e in eqs for v in e.variables)


def test_4_7_unlisted_shares_ledger_gets_a_role_and_a_stub(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", SHARES)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"role__shares": "balance"}))
    eqs = _eqs(repo, out)
    var = next(v for e in eqs for v in e.variables if v.name == "_shares")
    assert var.role == "balance" and var.jev["role"]["heuristicValue"] == ""
    eq = next(e for e in eqs if var in e.variables)
    assert "echidna_sum_of_balances_eq_totalSupply()" in eq.propertyStubs
    state = s.calls[0][0]
    assert set(state["variables"]) == {"_shares"}  # `owner` is not numeric
    assert set(state["variables"]["_shares"]["usedIn"]) == {"deposit", "withdraw"}
    _ids_resolve([v.jev for e in eqs for v in e.variables], out)


# ── 4.8 cross-contract passes (#3889) ──────────────────────────────────────

VAULT_CB = """pragma solidity ^0.8.0;
interface IERC20 { function transfer(address, uint256) external returns (bool); }
contract Vault {
    uint256 public totalAssets;
    IERC20 public token;
    function pay(address to, uint256 amount) external { totalAssets -= amount; token.transfer(to, amount); }
    function onFlashLoan(uint256 amount) external returns (bytes32) { totalAssets += amount; return 0; }
}
"""
ROUTER_ONLY = """pragma solidity ^0.8.0;
contract Router {
    address public vault;
    function route(address to, uint256 amount) external { (bool ok,) = vault.call(abi.encode(to, amount)); require(ok); }
}
"""


def _xacct(repo, out):
    from audit_core.phases.p4_manual_review.semi_automated_review import (
        analyze_cross_contract_accounting,
    )

    ga = {"callGraph": {"crossContractChains": [
        {"path": ["Router.route", "Vault.pay"], "contractsCrossed": ["Router", "Vault"]}]}}
    eqs = [AccountingEquation(contract="Vault", variables=[
        AccountingVar(contract="Vault", name="totalAssets", varType="uint256", role="totalAssets")])]
    return analyze_cross_contract_accounting(
        repo, graph_analysis=ga, accounting_equations=eqs, output_dir=out)


def _xrepo(tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", VAULT_CB)
    _write(repo / "src" / "Router.sol", ROUTER_ONLY)
    return repo


def test_4_8_keyless_passes_are_unchanged(keyless, tmp_path):
    r = _xacct(_xrepo(tmp_path), _out(tmp_path)).to_dict()
    assert r["flows"][0]["conservationStatus"] == "suspicious"
    assert len(r["callbackHazards"]) == 1
    assert "jev" not in _keys(r)


def test_4_8_helper_without_transfers_and_post_update_read(monkeypatch, tmp_path):
    repo = _xrepo(tmp_path)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"status": "verified", "risk": 0.0, "stale_0": 0.1}))
    r = _xacct(repo, out)
    flow = r.flows[0]
    assert flow.conservationStatus == "verified"
    assert flow.jev["conservationStatus"]["heuristicValue"] == "suspicious"
    assert flow.risk == flow.jev["risk"]["heuristicValue"]  # the Score never rewrites risk
    assert r.suspiciousFlows == 0
    # The callback reads totalAssets only after its update: the hazard leaves the
    # list and is recorded, not dropped.
    assert r.callbackHazards == []
    sup = r.jev["suppressedCallbackHazards"]
    assert sup[0]["staleVariable"] == "totalAssets"
    cb_state = next(st for st, q, _m in s.calls if "stale_0" in q)
    assert "onFlashLoan" in cb_state["callbacks"]
    _ids_resolve(r.to_dict(), out)


def test_4_8_unsure_stale_answer_keeps_the_hazard(monkeypatch, tmp_path):
    _keyed(monkeypatch, Stub({"status": ("verified", 0.4), "stale_0": 0.5}))
    r = _xacct(_xrepo(tmp_path), _out(tmp_path))
    assert r.flows[0].conservationStatus == "suspicious"
    assert len(r.callbackHazards) == 1 and r.callbackHazards[0].jev["staleRead"]["state"] == "unknown"


# ── 4.9 spec item enforced per layer (#3896) ───────────────────────────────

COOLDOWN = """pragma solidity ^0.8.0;
contract Vault {
    uint256 public cooldown;
    mapping(address => uint256) public last;
    function withdraw(uint256 a) external {
        // The guard line names `cooldown`, so token presence reads it as the
        // cooldown check, but it never compares the caller's last action.
        if (cooldown > 0) { last[msg.sender] = block.timestamp; }
        last[msg.sender] = a;
    }
    function redeem(uint256 a) external {
        _requireCooldown(msg.sender);
        last[msg.sender] = a;
    }
    function _requireCooldown(address u) internal view { require(block.timestamp > last[u] + 1 days, "cd"); }
}
"""

_FLOWS = {"flowSpecs": [
    {"flow": "withdraw", "preconditions": ["cooldown elapsed"]},
    {"flow": "redeem", "preconditions": ["cooldown elapsed"]},
]}


def _bl(repo, out, inv=None, tm=_FLOWS):
    from audit_core.phases.p4_manual_review.business_logic_review import (
        run_business_logic_review,
    )

    return run_business_logic_review(inv, threat_model=tm, repo=repo, output_dir=out)


def _flow_status(result: dict) -> dict[str, str]:
    return {i["spec"]: i["status"] for i in result["items"] if i["category"] == "flow-conformance"}


def test_4_9_keyless_flow_verdicts_are_unchanged(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", COOLDOWN)
    r = _bl(repo, _out(tmp_path))
    assert _flow_status(r) == {"withdraw": "enforced", "redeem": "unenforced"}
    assert "jev" not in _keys(r)


def test_4_9_mention_is_not_enforcement_and_a_helper_check_is(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", COOLDOWN)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"preconditions_0": lambda st, q:
                                  0.9 if "_requireCooldown" in st.get("calledFunctions", {})
                                  else 0.1}))
    r = _bl(repo, out)
    assert _flow_status(r) == {"withdraw": "unenforced", "redeem": "enforced"}
    w = next(i for i in r["items"] if i["spec"] == "withdraw")
    assert w["jev"]["heuristicValue"] == "enforced"
    assert w["jev"]["layers"]["preconditions"]["cooldown elapsed"]["heuristicValue"] is True
    assert len([c for c in s.calls if "preconditions_0" in c[1]]) == 2  # one request per flow
    _ids_resolve(r, out)


# ── 4.10 documented-invariant status (#3899) ───────────────────────────────

INV_SRC = """pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalAssets;
    uint256 public fee;
    function deposit(uint256 a) external { totalAssets += a; }
    function takeFee(uint256 f) external { fee = f; totalAssets -= f; }
}
"""
_INV = {"accounting": [
    {"description": "totalAssets covers every deposit", "related": ["Vault.deposit"]},
    {"description": "fees never exceed principal", "related": ["Vault.takeFee"]},
    {"description": "a property with no function", "related": []},
]}


def _status_of(st, q):
    return "enforced" if "deposit" in json.dumps(st.get("functions", {})) else "violated"


def test_4_10_keyless_invariants_stay_unknown_medium(keyless, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", INV_SRC)
    r = _bl(repo, _out(tmp_path), inv=_INV, tm=None)
    assert {(i["status"], i["severity"]) for i in r["items"]} == {("unknown", "medium")}


def test_4_10_enforced_and_violated_invariants_differ(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Vault.sol", INV_SRC)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({"status": _status_of, "severity": 3.0}))
    r = _bl(repo, out, inv=_INV, tm=None)
    by = {i["spec"]: i for i in r["items"]}
    assert by["totalAssets covers every deposit"]["status"] == "enforced"
    assert by["fees never exceed principal"]["status"] == "unenforced"
    assert by["fees never exceed principal"]["jev"]["status"]["label"] == "violated"
    assert by["a property with no function"]["status"] == "unknown"
    assert "jev" not in by["a property with no function"]
    assert by["fees never exceed principal"]["severity"] == "high"
    assert by["fees never exceed principal"]["jev"]["severity"]["heuristicValue"] == "medium"
    assert len(s.calls) == 2
    assert all("verified" not in _keys(i) for i in r["items"])
    _ids_resolve(r, out)


# ── 4.11 lifecycle hazard, terminal state, invariant pick (#3901) ──────────

LIFE_SRC = """pragma solidity ^0.8.0;
contract Pos {
    uint8 public s;
    function close() external { s = 3; }
    function request() external { s = 1; }
    function finish() external { s = 4; }
    function initialize() external { s = 0; }
}
"""
_ATK = {"lifecycle": [
    {"state": "PositionClosed", "entryFunctions": ["close"], "exitFunctions": []},
    {"state": "Pending", "entryFunctions": ["request"], "exitFunctions": []},
    {"state": "Done", "entryFunctions": ["finish"], "exitFunctions": [], "terminal": True},
    {"state": "Uninitialized → Initialized", "entryFunctions": ["initialize"],
     "exitFunctions": []},
], "invariants": ["a pending request can always be cancelled"]}


def _lc(repo, out, sm=None):
    from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review

    return run_lifecycle_review(copy.deepcopy(_ATK), sm, repo=repo, output_dir=out)


def _rows(r: dict) -> dict[str, dict]:
    return {i["state"]: i for i in r["items"]}


def test_4_11_keyless_rows_are_unchanged(keyless, tmp_path):
    from audit_core.phases.p4_manual_review.lifecycle_review import run_lifecycle_review

    repo = tmp_path / "repo"
    _write(repo / "src" / "Pos.sol", LIFE_SRC)
    assert _lc(repo, _out(tmp_path)) == run_lifecycle_review(copy.deepcopy(_ATK))


def test_4_11_terminal_answer_fills_the_unflagged_case(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Pos.sol", LIFE_SRC)
    out = _out(tmp_path)
    s = _keyed(monkeypatch, Stub({
        "terminal": lambda st, q: 0.9 if "PositionClosed" in q["instructions"] else 0.1,
        "hazard": ("no-exit", 0.4),
        "invariant": lambda st, q: ("inv_0", 0.9) if st["state"] == "Pending"
        else ("none of these", 0.9),
    }))
    rows = _rows(_lc(repo, out))
    # #1106 / #2424: a compound terminal name is terminal; the model agrees.
    assert rows["PositionClosed"]["hazard"] == "terminal-state"
    assert rows["PositionClosed"]["jev"]["terminal"]["heuristicValue"] is True
    # A state with no stem the model calls not terminal stays a stuck-state lead.
    assert rows["Pending"]["hazard"] == "no-exit"
    assert rows["Pending"]["invariant"] == "a pending request can always be cancelled"
    # An explicit flag and a one-way pseudo-state (#2368) are never asked about.
    asked_terminal = [st["state"] for st, q, _m in s.calls if "terminal" in q]
    assert set(asked_terminal) == {"PositionClosed", "Pending"}
    assert rows["Done"]["hazard"] == "terminal-state"
    assert rows["Uninitialized → Initialized"]["hazard"] == "terminal-state"
    _ids_resolve({"items": list(rows.values())}, out)


def test_4_11_explicit_terminal_flag_is_never_overridden(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Pos.sol", LIFE_SRC)
    _keyed(monkeypatch, Stub({"terminal": 0.0, "hazard": "no-exit", "severity": 3.0}))
    rows = _rows(_lc(repo, _out(tmp_path)))
    assert rows["Done"]["hazard"] == "terminal-state"
    assert rows["Uninitialized → Initialized"]["hazard"] == "terminal-state"
    assert rows["Done"]["jev"]["hazard"]["label"] == "no-exit"  # recorded, not applied


def test_4_11_reuses_p2_terminal_answer(monkeypatch, tmp_path):
    repo = tmp_path / "repo"
    _write(repo / "src" / "Pos.sol", LIFE_SRC)
    sm = {"machines": [{"enumName": "Status", "enumMembers": ["Pending"], "jev": {"terminal": {
        "Pending": {"decisionId": "JEV-p2term", "primitive": "noul", "answer": 0.95,
                    "probability": 0.95, "state": "yes"}}}}]}
    s = _keyed(monkeypatch, Stub({"hazard": ("x", 0.1)}))
    rows = _rows(_lc(repo, _out(tmp_path), sm))
    assert rows["Pending"]["jev"]["terminal"]["decisionId"] == "JEV-p2term"
    assert rows["Pending"]["hazard"] == "terminal-state"
    assert not any("terminal" in q for st, q, _m in s.calls if st["state"] == "Pending")
