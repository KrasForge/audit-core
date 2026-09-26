"""Phase 5 typed-decision consumers (#3717): 5.1 to 5.14.

Every consumer is exercised twice: with the key unset (the default here,
``tests/conftest.py`` deletes it), where the artefact must be byte-identical to
the one written before the model existed, and under a
:class:`~audit_core.jev.StubTransport`, where the answer must land beside the
heuristic value with its decision id and never over the hard evidence.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.models import SuiteWorkspace, TriagedInvariant
from audit_core.phases.p5_dynamic_analysis import jev_dynamic as jd
from audit_core.phases.p5_dynamic_analysis import semi_automated_testing as sat


def _choice(label: str, confidence: float) -> dict:
    return {"type": "choice", "choice": label, "confidence": confidence,
            "probabilities": {label: confidence}}


def _ids(output_root: Path) -> set[str]:
    return {d["id"] for d in jev.load_decisions(output_root)}


def _consumers(output_root: Path) -> list[str]:
    return [c for d in jev.load_decisions(output_root) for c in d.get("consumers") or []]


# ── 5.1 / 5.2: invariant triage ──────────────────────────────────────────────

_PREP = {"discoveredInvariants": [
    {"property": "totalSupply equals the sum of balances", "category": "accounting"},
    {"property": "totalSupply equals the sum of balances", "category": "accounting"},
    {"property": "sum of all balances is always totalSupply", "category": "accounting"},
]}
_INVS = {"authorization": [
    {"id": "INV-A1", "description": "only owner can pause",
     "assignedTo": "5C.3"},
]}
_TM = {"hypotheses": [{"hypothesis": "a donation inflates the share price"}]}


def _legacy_rows(rows: list[TriagedInvariant]) -> list[dict]:
    return [{"property": r.property, "source": r.source, "verdict": r.verdict,
             "assignedTo": r.assignedTo} for r in rows]


def test_triage_without_key_is_byte_identical_and_reports_the_skip(tmp_path):
    meta: list[dict] = []
    rows = sat.triage_invariants(_PREP, _INVS, _TM, records_out=meta)
    before = json.dumps(_legacy_rows(rows))
    reason = sat.jev_triage_invariants(
        rows, meta, repo=tmp_path, output_dir=tmp_path / "p5_dynamic_analysis")
    assert "TYPESAFE_API_KEY" in reason
    ws = SuiteWorkspace(triagedInvariants=rows).to_dict()
    assert json.dumps(ws["triagedInvariants"]) == before
    assert not (tmp_path / jev.DECISIONS_FILE).exists()


def test_records_out_is_aligned_with_rows():
    meta: list[dict] = []
    rows = sat.triage_invariants(_PREP, _INVS, _TM, records_out=meta)
    assert len(meta) == len(rows) == 5
    assert meta[3]["record"]["id"] == "INV-A1"


def test_triage_answers_sit_beside_the_verdict(tmp_path):
    first = "triagedInvariants[0]"

    def answer(name, q, state):
        if name == "testWorthy":
            return 0.2 if "donation" in state["invariant"] else 0.9
        if name == "paraphraseOf":
            return first if "sum of all" in state["invariant"] else "none"
        if name == "lane":
            return "5C.7"
        return None

    stub = StubTransport(answer)
    out = tmp_path / "p5_dynamic_analysis"
    meta: list[dict] = []
    rows = sat.triage_invariants(_PREP, _INVS, _TM, records_out=meta)
    with jev.override_transport(stub):
        assert sat.jev_triage_invariants(rows, meta, repo=tmp_path, output_dir=out) == ""
    # The exact-string duplicate folded without a model call: 4 test-worthy rows.
    assert len(stub.calls) == 4
    assert rows[1].verdict == "duplicate" and not rows[1].jev
    worthy = [r for r in rows if r.verdict == "test-worthy"]
    ids = _ids(tmp_path)
    for r in worthy:
        assert r.jev["verdict"]["jevDecisionId"] in ids
        assert r.jev["verdict"]["heuristicValue"] == "test-worthy"
    # A low probability does not flip the verdict: the agent confirms.
    assert rows[4].verdict == "test-worthy"
    assert rows[4].jev["verdict"]["jevProbability"] == pytest.approx(0.2)
    # The paraphrase keeps both rows; only the later one carries the proposal.
    assert rows[2].duplicateOf == first and rows[0].duplicateOf == ""
    assert rows[2].jev["duplicateOf"]["jevDecisionId"] in ids
    # The lane: model-assigned with the lookup kept, except where an auditor set one.
    assert rows[0].assignedTo == "5C.7"
    assert rows[0].jev["assignedTo"]["heuristicValue"] == "5C.3"
    assert rows[3].assignedTo == "5C.8"  # INV-A1 carries an auditor lane
    assert rows[3].jev["assignedTo"]["answer"] == "5C.7"
    consumers = _consumers(tmp_path)
    assert "p5_dynamic_analysis/test-workspace.json#triagedInvariants[0].verdict" in consumers
    ws = SuiteWorkspace(triagedInvariants=rows).to_dict()
    assert ws["triagedInvariants"][2]["duplicateOf"] == first
    assert "duplicateOf" not in ws["triagedInvariants"][0]


def test_low_confidence_lane_stays_with_the_lookup(tmp_path):
    def answer(name, q, state):
        return _choice("5C.7", 0.3) if name == "lane" else 0.9

    meta: list[dict] = []
    rows = sat.triage_invariants(_PREP, {}, {}, records_out=meta)
    with jev.override_transport(StubTransport(answer)):
        sat.jev_triage_invariants(rows, meta, repo=None, output_dir=tmp_path)
    assert rows[0].assignedTo == "5C.3"
    assert rows[0].jev["assignedTo"]["answer"] == "unknown"


# ── 5.11: invariant-to-run matching ──────────────────────────────────────────


def _forge_file(tmp_path: Path, names: list[str]) -> None:
    body = {"test/Inv.t.sol:Inv": {"test_results": {
        n: {"status": "Success", "reason": None, "counterexample": None,
            "decoded_logs": [], "kind": {}} for n in names}}}
    (tmp_path / "forge-results.json").write_text(json.dumps(body))


def test_run_matching_without_key_keeps_the_count(tmp_path):
    _forge_file(tmp_path, ["invariant_supplyConserved"])
    prep = {"discoveredInvariants": [{"property": "Total supply is conserved"}]}
    agg = sat.aggregate_results(tmp_path, prep)
    assert agg["untestedInvariants"] == 1
    assert "invariantPairings" not in agg and "jev" not in agg


def test_reworded_invariant_leaves_untested_with_a_decision(tmp_path):
    _forge_file(tmp_path, ["invariant_supplyConserved", "invariant_TotalAssets"])
    prep = {"discoveredInvariants": [
        {"property": "Total supply is conserved"},
        {"property": "Total assets"},
        {"property": "no one can drain the vault"},
    ]}

    def answer(name, q, state):
        return ("invariant_supplyConserved" if "supply" in state["invariant"]
                else "none")

    stub = StubTransport(answer)
    with jev.override_transport(stub):
        agg = sat.aggregate_results(tmp_path, prep)
    # "Total assets" matched by exact key: no request was made about it.
    assert len(stub.calls) == 2
    assert agg["untestedInvariants"] == 1
    assert agg["jev"]["untestedInvariants"]["heuristicValue"] == 2
    (pair,) = agg["invariantPairings"]
    assert pair["run"] == "invariant_supplyConserved"
    assert pair["jevDecisionId"] in _ids(tmp_path)


# ── 5.3: consolidated order inside a tier, same-property proposals ───────────

from audit_core.phases.p5_dynamic_analysis import invariant_consolidation as ic  # noqa: E402

_CONS_SOURCES = {
    "invariants": {"accounting": [
        {"id": "P2-1", "description": "alpha holds",
         "related": ["deposit (src/Vault.sol)"]},
        {"id": "P2-2", "description": "beta holds",
         "related": ["deposit (src/Vault.sol)"]},
        {"id": "P2-3", "description": "shares never exceed assets",
         "related": ["deposit (src/Vault.sol)"]},
    ]},
    "untested_invariants": {"invariants": [
        {"id": "U-1", "description": "totalShares must stay <= totalAssets",
         "source": "src/Vault.sol:3"},
    ]},
}


def _tiers(result) -> dict[str, set[str]]:
    out: dict[str, set[str]] = {}
    for e in result.invariants:
        out.setdefault(e.evidence, set()).add(e.description)
    return out


def test_consolidation_without_key_is_byte_identical(tmp_path):
    before = ic.build(_CONS_SOURCES).to_dict()
    result = ic.run_consolidate_invariants(
        tmp_path, _CONS_SOURCES, output_dir=tmp_path / "p5_dynamic_analysis")
    assert json.dumps(result.to_dict()) == json.dumps(before)
    assert "mergeProposals" not in result.to_dict()


def test_score_reorders_only_inside_a_tier_and_pairs_the_paraphrase(tmp_path):
    def answer(name, q, state):
        if name == "priority":
            return {"alpha holds": 0, "beta holds": 4}.get(state["property"], 2)
        ids = {i["id"]: i["description"] for i in state["invariants"]}
        a, b = name.split("~")
        both = {ids[a], ids[b]}
        return 0.9 if both == {"shares never exceed assets",
                               "totalShares must stay <= totalAssets"} else 0.1

    heuristic = ic.build(_CONS_SOURCES)
    with jev.override_transport(StubTransport(answer)):
        result = ic.run_consolidate_invariants(
            tmp_path, _CONS_SOURCES, output_dir=tmp_path / "p5_dynamic_analysis")
    assert _tiers(result) == _tiers(heuristic)
    order = [e.description for e in result.invariants]
    assert order[0] == "totalShares must stay <= totalAssets"   # hand-recorded tier first
    assert order[1:] == ["beta holds", "shares never exceed assets", "alpha holds"]
    assert [e.id for e in result.invariants] == ["INV-001", "INV-002", "INV-003", "INV-004"]
    ids = _ids(tmp_path)
    beta = result.invariants[1]
    assert beta.jev["order"]["jevDecisionId"] in ids
    assert beta.jev["order"]["heuristicValue"] == "INV-003"
    (proposal,) = result.mergeProposals
    assert {s["id"] for s in proposal["sources"]} == {"P2-3", "U-1"}
    assert proposal["jevDecisionId"] in ids
    assert len(result.invariants) == len(heuristic.invariants)   # proposed, not merged
    tagged = [e for e in result.invariants if e.jev.get("mergeProposals")]
    assert len(tagged) == 2


# ── 5.4: derived-invariant fuzz priority ─────────────────────────────────────

from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (  # noqa: E402
    run_invariant_derivation,
)

_VAULT = """
pragma solidity ^0.8.20;
contract Vault is ERC4626 {
    function convertToAssets(uint256 s) public view returns (uint256) {}
    function convertToShares(uint256 a) public view returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
    function totalSupply() public view returns (uint256) {}
    function balanceOf(address a) public view returns (uint256) {}
    function deposit(uint256 a) external {}
}
"""


def test_derivation_without_key_is_byte_identical(tmp_path):
    src = [("src/Vault.sol", _VAULT)]
    plain = run_invariant_derivation(Path("."), src).to_dict()
    keyed = run_invariant_derivation(
        Path("."), src, output_dir=tmp_path / "p5_dynamic_analysis").to_dict()
    assert json.dumps(keyed) == json.dumps(plain)
    assert all("jev" not in i for i in keyed["candidateInvariants"])


def test_derivation_score_reorders_the_same_set(tmp_path):
    src = [("src/Vault.sol", _VAULT)]
    heuristic = run_invariant_derivation(Path("."), src)
    last = heuristic.candidateInvariants[-1].id

    def answer(name, q, state):
        assert state["contract_context"]["contract"] == "Vault"
        return 4 if state["invariant"] == next(
            i.description or i.id for i in heuristic.candidateInvariants
            if i.id == last) else 1

    with jev.override_transport(StubTransport(answer)):
        res = run_invariant_derivation(
            Path("."), src, output_dir=tmp_path / "p5_dynamic_analysis")
    assert sorted(i.id for i in res.candidateInvariants) == sorted(
        i.id for i in heuristic.candidateInvariants)
    assert res.candidateInvariants[0].id == last
    ids = _ids(tmp_path)
    for inv in res.candidateInvariants:
        assert inv.jev["fuzzPriority"]["jevDecisionId"] in ids
        assert inv.jev["fuzzPriority"]["heuristicValue"] == inv.severity
    assert any(c.endswith(".fuzzPriority") for c in _consumers(tmp_path))


# ── 5.5: the contingent discharge pool ───────────────────────────────────────

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (  # noqa: E402
    gate_on_discharge,
    score_contingent_pool,
)

_CANDS = [
    ("T1", "target.a() >= 0"),
    ("C1", "target.totalAssets() >= target.totalSupply()"),
    ("X1", "target.a() < 0"),
    ("C2", "target.debt() <= target.collateral()"),
]
_DISCHARGE = {"status": "run", "verdicts": [
    {"id": "T1", "expression": "target.a() >= 0", "verdict": "tautology", "degenerate": True},
    {"id": "C1", "expression": "target.totalAssets() >= target.totalSupply()",
     "verdict": "contingent"},
    {"id": "X1", "expression": "target.a() < 0", "verdict": "contradiction",
     "degenerate": True},
    {"id": "C2", "expression": "target.debt() <= target.collateral()",
     "verdict": "contingent"},
]}
_GATE_CONSUMER = "p5_dynamic_analysis/invariant-suite.json#dischargeGate.decisions"


def test_gate_without_key_is_byte_identical(tmp_path):
    plain = gate_on_discharge(_CANDS, _DISCHARGE)
    prio = score_contingent_pool(_CANDS, _DISCHARGE, repo=tmp_path,
                                 output_dir=tmp_path, consumer=_GATE_CONSUMER)
    assert prio == {}
    gated = gate_on_discharge(_CANDS, _DISCHARGE, contingent_priority=prio)
    assert json.dumps(gated.to_dict()) == json.dumps(plain.to_dict())
    assert gated.order() == plain.order() == (1, 3)


def test_score_orders_only_the_contingent_pool(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "L.sol").write_text(
        "pragma solidity ^0.8.0;\ncontract L {\n"
        "  function debt() public view returns (uint256) { return 1; }\n"
        "  function collateral() public view returns (uint256) { return 2; }\n}\n")
    seen: list[str] = []

    def answer(name, q, state):
        seen.append(state["id"])
        if state["id"] == "C2":
            assert "debt" in state["constrainedFunctions"]
        return 4 if state["id"] == "C2" else 1

    with jev.override_transport(StubTransport(answer)):
        prio = score_contingent_pool(_CANDS, _DISCHARGE, repo=tmp_path,
                                     output_dir=tmp_path, consumer=_GATE_CONSUMER)
    assert sorted(seen) == ["C1", "C2"]            # never asked about T1 / X1
    plain = gate_on_discharge(_CANDS, _DISCHARGE)
    gated = gate_on_discharge(_CANDS, _DISCHARGE, contingent_priority=prio)
    assert [d.to_dict() for d in gated.dropped] == [d.to_dict() for d in plain.dropped]
    assert {d.verdict for d in gated.dropped} == {"tautology", "contradiction"}
    assert gated.order() == (3, 1)
    rows = {d["id"]: d for d in gated.to_dict()["decisions"]}
    assert "jev" not in rows["T1"] and "jev" not in rows["X1"]
    assert rows["C2"]["jev"]["fuzzPriority"]["jevDecisionId"] in _ids(tmp_path)
    assert all(c.startswith(_GATE_CONSUMER) and c.endswith(("[C1].priority", "[C2].priority"))
               for c in _consumers(tmp_path))


# ── 5.6: counterexample triage ───────────────────────────────────────────────

from audit_core.models import DynamicAnalysisResults  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import invariant_harness as ih  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import manual_dynamic_analysis as mda  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import smtchecker as smt  # noqa: E402
from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (  # noqa: E402
    harness_violations,
)

_FORGE_FAIL = """
Ran 3 tests for test/audit-core/Invariants.t.sol:Invariants
[FAIL: solvency broken] invariant_solvency() (runs: 1, calls: 1, reverts: 0)
[FAIL: ghost conservation]
	[Sequence] (original: 2, shrunk: 1)
		sender=0x01 addr=[test/audit-core/Handler.sol:Handler]0x02 calldata=donate(uint256) args=[5]
 invariant_ghostConservation() (runs: 1, calls: 1, reverts: 0)
[FAIL: invariant_x not implemented] invariant_x() (runs: 1, calls: 1, reverts: 0)
Test result: FAILED. 0 passed; 3 failed
"""

_LEGACY_VIOLATION_KEYS = {"property", "method", "tool", "counterexample", "severity", "findingId"}


def _fake_forge(monkeypatch, output: str) -> None:
    class _Proc:
        returncode = 1
        stdout = output
        stderr = ""

    monkeypatch.setattr(ih, "which", lambda name: True)
    monkeypatch.setattr(ih, "run", lambda *a, **k: _Proc())


def _harness_repo(tmp_path: Path) -> Path:
    d = tmp_path / "test" / "audit-core"
    d.mkdir(parents=True)
    (d / "Invariants.t.sol").write_text(
        "contract Invariants {\n"
        "  function invariant_solvency() public { assertLe(target.owed(), target.held()); }\n"
        "  function invariant_ghostConservation() public {\n"
        "    assertLe(handler.ghost_sumDeposits(), target.totalAssets() + handler.ghost_sumWithdrawals());\n"
        "  }\n}\n")
    (d / "Handler.sol").write_text(
        "contract Handler {\n"
        "  function donate(uint256 a) public { token.transfer(address(target), a); }\n}\n")
    return tmp_path


def test_violations_without_key_keep_their_legacy_shape(tmp_path, monkeypatch):
    _fake_forge(monkeypatch, _FORGE_FAIL)
    res = ih.run_invariants(_harness_repo(tmp_path), output_dir=tmp_path / "out")
    assert [v["property"] for v in res["violations"]] == [
        "invariant_solvency", "invariant_ghostConservation"]
    assert all(set(v) == _LEGACY_VIOLATION_KEYS for v in res["violations"])
    _runs, viols = mda._campaign_to_models(res)
    dumped = DynamicAnalysisResults(violations=viols).to_dict()["violations"]
    assert all(set(v) == _LEGACY_VIOLATION_KEYS for v in dumped)


def test_each_violation_is_classed_and_the_stub_is_never_sent(tmp_path, monkeypatch):
    _fake_forge(monkeypatch, _FORGE_FAIL)
    repo = _harness_repo(tmp_path)
    seen: list[dict] = []

    def answer(name, q, state):
        seen.append(state)
        if "ghost_sumDeposits" in state.get("propertySource", ""):
            assert "donate" in state["handlerFunctions"]
            return "fee/donation-sink"
        return "real-breach"

    plain = ih.run_invariants(repo, output_dir=tmp_path / "out")
    with jev.override_transport(StubTransport(answer)):
        res = ih.run_invariants(repo, output_dir=tmp_path / "out")
    assert len(seen) == 2 and all(s["property"] != "invariant_x" for s in seen)
    assert len(res["violations"]) == len(plain["violations"])
    assert [v["severity"] for v in res["violations"]] == [
        v["severity"] for v in plain["violations"]]
    by_prop = {v["property"]: v for v in res["violations"]}
    assert by_prop["invariant_ghostConservation"]["triageClass"] == "fee/donation-sink"
    assert by_prop["invariant_solvency"]["triageClass"] == "real-breach"
    for v in res["violations"]:
        assert v["jev"]["triageClass"]["jevDecisionId"] in _ids(tmp_path / "out")
    # The class survives the 5C campaign mapping into test-results.json.
    _runs, viols = mda._campaign_to_models(res)
    dumped = DynamicAnalysisResults(violations=viols).to_dict()["violations"]
    assert {v["triageClass"] for v in dumped} == {"real-breach", "fee/donation-sink"}


def test_a_low_confidence_class_lands_as_unknown(tmp_path, monkeypatch):
    _fake_forge(monkeypatch, _FORGE_FAIL)
    with jev.override_transport(StubTransport(
            lambda n, q, s: _choice("harness-setup", 0.4))):
        res = ih.run_invariants(_harness_repo(tmp_path), output_dir=tmp_path)
    assert {v["triageClass"] for v in res["violations"]} == {"unknown"}


def _smt_result() -> dict:
    findings = [
        {"target": "overflow", "file": "src/C.sol", "line": 3, "engine": "chc",
         "code": "4984", "message": "Overflow", "counterexample": "x = 2**256-1"},
        {"target": "divByZero", "file": "src/C.sol", "line": 4, "engine": "chc",
         "code": "4281", "message": "Division by zero", "counterexample": ""},
    ]
    return {"tool": "smtchecker", "engine": "chc", "findings": findings,
            "violations": smt._to_violations(findings), "provenProperties": [],
            "testRuns": []}


def test_smtchecker_without_key_is_unchanged(tmp_path):
    before = json.dumps(_smt_result())
    after = smt._jev_triage(_smt_result(), tmp_path, tmp_path)
    assert json.dumps(after) == before
    sa = smt.fold_into_static_analysis(None, after)
    assert all("jev" not in f for f in sa["runs"][0]["findings"])


def test_smtchecker_counterexample_is_classed_and_its_reachability_advised(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "C.sol").write_text(
        "contract C {\n  function f(uint x) public {\n    uint y = x + 1;\n"
        "    uint z = 1 / x;\n  }\n}\n")
    asked: dict[str, set[str]] = {}

    def answer(name, q, state):
        asked.setdefault(state["property"], set()).add(name)
        assert "function f" in state["function"]
        return 0.2 if name == "reachable" else "real-breach"

    with jev.override_transport(StubTransport(answer)):
        res = smt._jev_triage(_smt_result(), tmp_path, tmp_path)
    # One request per diagnostic; reachability only where there is a counterexample.
    assert asked == {"overflow": {"triageClass", "reachable"}, "divByZero": {"triageClass"}}
    over = res["violations"][0]
    assert over["severity"] == "high" and over["triageClass"] == "real-breach"
    assert over["jev"]["reachable"]["jevProbability"] == pytest.approx(0.2)
    sa = smt.fold_into_static_analysis(None, res)
    rows = sa["runs"][0]["findings"]
    assert len(rows) == 2
    assert rows[0]["jev"]["reachable"]["jevDecisionId"] in _ids(tmp_path)
    assert [r["severity"] for r in rows] == ["high", "medium"]


def test_two_instance_break_carries_the_campaign_class():
    manifest = {"status": "scaffolded", "assertedInvariants": ["XI-1"]}
    from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
        HARNESS_INVARIANTS,
    )
    prop = sorted(HARNESS_INVARIANTS)[0]
    plain = harness_violations(manifest, {"violations": [
        {"property": prop, "counterexample": "sum broke"}]})
    assert "triageClass" not in plain[0] and "jev" not in plain[0]
    classed = harness_violations(manifest, {"violations": [
        {"property": prop, "counterexample": "sum broke", "triageClass": "real-breach",
         "jev": {"triageClass": {"jevDecisionId": "JEV-000000000000"}}}]})
    assert classed[0]["triageClass"] == "real-breach"
    assert classed[0]["jev"]["triageClass"]["jevDecisionId"] == "JEV-000000000000"


# ── 5.7: forge result classification ─────────────────────────────────────────

_FORGE_JSON = {"test/Vault.t.sol:VaultTest": {"test_results": {
    "setUp()": {"status": "Failure", "reason": "setup failed: EvmError: Revert",
                "counterexample": None, "decoded_logs": []},
    "test_withdrawDrains()": {"status": "Failure",
                              "reason": "assertion failed: 100 > 90",
                              "counterexample": None, "decoded_logs": []},
    "test_ok()": {"status": "Success", "reason": None, "counterexample": None,
                  "decoded_logs": []},
}}}


def _forge_repo(tmp_path: Path) -> Path:
    (tmp_path / "test").mkdir()
    (tmp_path / "test" / "Vault.t.sol").write_text(
        "contract VaultTest {\n"
        "  function setUp() public { vault = new Vault(address(0)); }\n"
        "  function test_withdrawDrains() public { assertGt(100, 90); }\n}\n")
    (tmp_path / "forge.json").write_text(json.dumps(_FORGE_JSON))
    return tmp_path


def _forge_answer(name, q, state):
    return "harness-setup" if "setup failed" in state["reason"] else "real-breach"


def test_forge_parse_is_unchanged_with_and_without_the_model(tmp_path):
    repo = _forge_repo(tmp_path)
    raw = json.dumps(_FORGE_JSON)
    plain = mda.parse_forge_test_results(raw)
    runs, viols, _ = mda.collect_results_from_file(
        repo / "forge.json", "forge", repo=repo, output_dir=tmp_path / "out")
    assert [(r.property, r.result) for r in runs] == [(r.property, r.result) for r in plain]
    dumped = DynamicAnalysisResults(testRuns=runs, violations=viols).to_dict()
    assert all("triageClass" not in r and "jev" not in r for r in dumped["testRuns"])
    with jev.override_transport(StubTransport(_forge_answer)):
        failed: list = []
        keyed = mda.parse_forge_test_results(raw, failed_items=failed)
        mda.triage_forge_failures(failed, repo=repo, output_dir=tmp_path / "out")
    assert [(r.property, r.result) for r in keyed] == [(r.property, r.result) for r in plain]


def test_setup_revert_is_a_harness_artefact_not_a_property_failure(tmp_path):
    repo = _forge_repo(tmp_path)
    states: list[dict] = []

    def answer(name, q, state):
        states.append(state)
        return _forge_answer(name, q, state)

    with jev.override_transport(StubTransport(answer)):
        runs, viols, _ = mda.collect_results_from_file(
            repo / "forge.json", "forge", repo=repo, output_dir=tmp_path / "out")
    by = {r.property: r for r in runs}
    assert by["setUp()"].result == "fail" and by["setUp()"].triageClass == "harness-setup"
    assert by["test_withdrawDrains()"].result == "fail"
    assert by["test_withdrawDrains()"].triageClass == "real-breach"
    assert by["test_ok()"].triageClass == ""                    # a pass is not asked about
    assert any("new Vault" in s.get("setUpSource", "") for s in states)
    assert {v.triageClass for v in viols} == {"harness-setup", "real-breach"}
    assert by["setUp()"].jev["triageClass"]["jevDecisionId"] in _ids(tmp_path / "out")


# ── 5.8: Certora vacuity advice (the SMTChecker half is tested with 5.6) ─────

from audit_core.phases.p5_dynamic_analysis import certora_spec as cs  # noqa: E402

_SPEC = """
rule stub() { assert true; }
rule impossible(env e) { require e.msg.value > 5; require e.msg.value < 3; assert totalSupply() >= 0; }
rule solvent(env e) { assert totalAssets() >= totalSupply(); }
"""
_SRC = "contract Vault {\n  uint256 public totalAssets;\n  function deposit() external {}\n}\n"


def test_certora_vacuity_without_key_adds_nothing(tmp_path):
    spec = tmp_path / "Vault.spec"
    spec.write_text(_SPEC)
    assert cs.vacuous_rule_names(spec) == {"stub"}
    assert cs.advise_vacuity(["impossible", "solvent"], spec, contract="Vault",
                             source_text=_SRC, output_dir=tmp_path) == []


def test_certora_vacuity_is_advisory_per_proven_rule(tmp_path):
    spec = tmp_path / "Vault.spec"
    spec.write_text(_SPEC)

    def answer(name, q, state):
        assert state["contract_context"]["contract"] == "Vault"
        return 0.85 if "msg.value < 3" in state["rule"] else 0.05

    with jev.override_transport(StubTransport(answer)):
        advice = cs.advise_vacuity(["impossible", "solvent"], spec, contract="Vault",
                                   source_text=_SRC, output_dir=tmp_path)
    assert cs.vacuous_rule_names(spec) == {"stub"}          # the regex set is unchanged
    by = {a["rule"]: a for a in advice}
    assert by["impossible"]["jevProbability"] == pytest.approx(0.85)
    assert by["solvent"]["jevProbability"] == pytest.approx(0.05)
    assert all(a["jevDecisionId"] in _ids(tmp_path) for a in advice)


# ── 5.9: same-observation merge hints ────────────────────────────────────────

import copy  # noqa: E402

from audit_core.dyn_dedupe import (  # noqa: E402
    annotate_merge_hints,
    dedupe_dynamic_results,
    merge_hint_pairs,
)
from audit_core.models import SuiteRun, Violation  # noqa: E402


def _dyn() -> dict:
    return {"violations": [
        {"property": "check_solvency", "method": "symbolic", "tool": "halmos",
         "counterexample": "x=0x10", "severity": "high", "findingId": ""},
        {"property": "check_solvency", "method": "formal", "tool": "certora",
         "counterexample": "x = 16", "severity": "high", "findingId": ""},
        {"property": "check_solvency", "method": "symbolic", "tool": "halmos",
         "counterexample": "x=0x10", "severity": "high", "findingId": ""},
        {"property": "other", "method": "symbolic", "tool": "halmos",
         "counterexample": "", "severity": "high", "findingId": ""},
    ], "testRuns": [], "provenProperties": []}


def test_merge_hints_without_key_change_nothing(tmp_path):
    data = dedupe_dynamic_results(_dyn())
    before = json.dumps(data)
    assert merge_hint_pairs(data) == [("violations", 0, 1)]
    assert "TYPESAFE_API_KEY" in annotate_merge_hints(data, output_dir=tmp_path)
    assert json.dumps(data) == before


def test_merge_hint_is_a_hint_on_both_rows_never_a_merge(tmp_path):
    plain = dedupe_dynamic_results(_dyn())
    data = dedupe_dynamic_results(_dyn())
    with jev.override_transport(StubTransport(lambda n, q, s: 0.92)):
        assert annotate_merge_hints(data, output_dir=tmp_path) == ""
    assert len(data["violations"]) == len(plain["violations"]) == 3
    a, b = data["violations"][0], data["violations"][1]
    assert a["mergeHint"][0]["with"] == "violations[1]"
    assert b["mergeHint"][0]["with"] == "violations[0]"
    assert a["mergeHint"][0]["jevDecisionId"] in _ids(tmp_path)
    assert "mergeHint" not in data["violations"][2]
    # Re-folding still collapses only the exact duplicates.
    again = dedupe_dynamic_results(copy.deepcopy(data))
    assert len(again["violations"]) == 3


def test_result_rows_carry_the_hint_through_the_model(tmp_path):
    result = DynamicAnalysisResults(
        violations=[Violation(**r) for r in _dyn()["violations"][:2]],
        testRuns=[SuiteRun(property="p", tool="forge", result="fail")])
    plain = json.dumps(result.to_dict())
    mda.annotate_result_merge_hints(result, output_dir=tmp_path)
    assert json.dumps(result.to_dict()) == plain
    with jev.override_transport(StubTransport(lambda n, q, s: 0.7)):
        mda.annotate_result_merge_hints(result, output_dir=tmp_path)
    dumped = result.to_dict()
    assert dumped["violations"][0]["mergeHint"][0]["jevProbability"] == pytest.approx(0.7)
    assert "mergeHint" not in dumped["testRuns"][0]


# ── 5.10: violation-to-finding join proposal ─────────────────────────────────


def _findings() -> dict:
    return {"findings": [
        {"id": "F-001", "title": "Withdraw lets a user take more than their share",
         "rootCause": "shares are burned after the transfer", "location": "src/V.sol:40"},
        {"id": "F-002", "title": "Owner can pause forever", "rootCause": "no timelock"},
    ]}


def _viols() -> list[Violation]:
    return [
        Violation(property="invariant_userCannotWithdrawMoreThanDeposited",
                  method="invariant-fuzz", tool="forge", counterexample="withdraw(5)",
                  severity="high"),
        Violation(property="Owner can pause forever", method="invariant-fuzz",
                  tool="forge", severity="high"),
    ]


def _confirmed(findings: dict) -> set[str]:
    return {f["id"] for f in findings["findings"] if f.get("dynamicallyConfirmed")}


def test_finding_join_without_key_is_byte_identical(tmp_path):
    plain = mda.update_findings_with_violations(_findings(), _viols())
    viols = _viols()
    proposals = mda.propose_finding_joins(_findings(), viols, output_dir=tmp_path)
    assert proposals == {}
    keyed = mda.update_findings_with_violations(_findings(), viols, proposals=proposals)
    assert json.dumps(keyed) == json.dumps(plain)
    assert all("proposedFindingId" not in v
               for v in DynamicAnalysisResults(violations=viols).to_dict()["violations"])


def test_reworded_violation_is_proposed_not_confirmed(tmp_path):
    asked: list[str] = []

    def answer(name, q, state):
        asked.append(state["violation"]["property"])
        return "F-001"

    plain = mda.update_findings_with_violations(_findings(), _viols())
    viols = _viols()
    with jev.override_transport(StubTransport(answer)):
        proposals = mda.propose_finding_joins(_findings(), viols, output_dir=tmp_path)
    # The exact-title violation joins without a question.
    assert asked == ["invariant_userCannotWithdrawMoreThanDeposited"]
    keyed = mda.update_findings_with_violations(_findings(), viols, proposals=proposals)
    assert _confirmed(keyed) == _confirmed(plain) == {"F-002", "DYN-001"}
    dyn = next(f for f in keyed["findings"] if f["id"] == "DYN-001")
    assert dyn["proposedFindingId"] == "F-001" and dyn["dynamicallyConfirmed"] is True
    assert viols[0].proposedFindingId == "F-001"
    assert viols[0].jev["proposedFindingId"]["jevDecisionId"] in _ids(tmp_path)
    f1 = next(f for f in keyed["findings"] if f["id"] == "F-001")
    assert "dynamicallyConfirmed" not in f1


# ── 5.12: rounding beneficiary from the body ─────────────────────────────────

from audit_core.models import ReferenceDifferential  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import reference_differential as rd  # noqa: E402

_SETTLE_SRC = (
    "pragma solidity ^0.8.0;\ncontract Pool {\n"
    "  function _settle(uint256 debt, uint256 rate) public pure returns (uint256) {\n"
    "    return debt.mulDivUp(rate, 1e18); // owed to the protocol\n  }\n"
    "  function previewRedeem(uint256 s) public pure returns (uint256) { return s; }\n}\n")
_ONCHAIN = [rd.Observation("_settle", (10, 3), 4), rd.Observation("previewRedeem", (7,), 6)]
_REFERENCE = [rd.Observation("_settle", (10, 3), 3), rd.Observation("previewRedeem", (7,), 7)]


def _measured(divs) -> list[tuple]:
    return [(d.function, d.args, d.onchain, d.reference, d.delta, d.direction) for d in divs]


def test_rounding_without_key_is_byte_identical(tmp_path):
    (tmp_path / "Pool.sol").write_text(_SETTLE_SRC)
    plain = rd.diff_vectors(_ONCHAIN, _REFERENCE)
    credits = rd.jev_rounding_credits(_ONCHAIN, _REFERENCE, repo=tmp_path,
                                      path="Pool.sol", output_dir=tmp_path)
    assert credits == {}
    keyed = rd.diff_vectors(_ONCHAIN, _REFERENCE, credits=credits)
    doc = lambda ds: json.dumps(ReferenceDifferential(divergences=ds).to_dict())  # noqa: E731
    assert doc(keyed) == doc(plain)


def test_a_nameless_settle_rounding_up_what_is_owed_is_the_protocols(tmp_path):
    (tmp_path / "Pool.sol").write_text(_SETTLE_SRC)

    def answer(name, q, state):
        if "mulDivUp" in state.get("function", ""):
            assert state["measuredDirections"] == ["ceil"]
            return "protocol"
        return _choice("caller", 0.4)       # below the threshold: the name stands

    with jev.override_transport(StubTransport(answer)):
        credits = rd.jev_rounding_credits(_ONCHAIN, _REFERENCE, repo=tmp_path,
                                          path="Pool.sol", output_dir=tmp_path)
    plain = rd.diff_vectors(_ONCHAIN, _REFERENCE)
    keyed = rd.diff_vectors(_ONCHAIN, _REFERENCE, credits=credits)
    assert sorted(_measured(keyed)) == sorted(_measured(plain))   # measuredDeltas untouched
    by = {d.function: d for d in keyed}
    settle = by["_settle"]
    assert settle.credits == "protocol"
    assert settle.jev["credits"]["heuristicValue"] == "unknown"
    assert settle.jev["credits"]["jevDecisionId"] in _ids(tmp_path)
    assert settle.favoursCaller is False
    redeem = by["previewRedeem"]
    assert redeem.jev["credits"]["answer"] == "unknown"
    assert redeem.credits == {d.function: d for d in plain}["previewRedeem"].credits


# ── 5.13: gas/DoS hotspot grading ────────────────────────────────────────────

from audit_core.phases.p5_dynamic_analysis import gas_dos_testing as gdt  # noqa: E402

_OWNER_LIST = """\
pragma solidity ^0.8.0;
contract A {
    address[] public payees;
    function addPayee(address r) external onlyOwner { payees.push(r); }
    function payAll() external {
        for (uint256 i = 0; i < payees.length; i++) {
            payable(payees[i]).transfer(1 ether);
        }
    }
}
"""
_OPEN_LIST = _OWNER_LIST.replace("contract A", "contract B").replace(" onlyOwner", "")


def _gas_repo(tmp_path: Path) -> Path:
    for rel, body in (("src/A.sol", _OWNER_LIST), ("src/B.sol", _OPEN_LIST)):
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(body)
    return tmp_path


def _locations(res: dict) -> list[tuple]:
    return sorted((h["file"], h["line"], h["kind"]) for h in res["hotspots"])


def test_gas_without_key_is_byte_identical(tmp_path, monkeypatch):
    monkeypatch.setattr(gdt.runner, "which", lambda name: False)
    repo = _gas_repo(tmp_path)
    a = gdt.run_gas_dos_testing(repo, skip_tools=True)
    b = gdt.run_gas_dos_testing(repo, skip_tools=True, output_dir=tmp_path / "out")
    b["harnessScaffoldPath"] = a["harnessScaffoldPath"]
    assert json.dumps(a) == json.dumps(b)
    assert all("jev" not in h for h in b["hotspots"])


def test_owner_only_growth_is_not_ordered_above_open_growth(tmp_path, monkeypatch):
    monkeypatch.setattr(gdt.runner, "which", lambda name: False)
    repo = _gas_repo(tmp_path)
    plain = gdt.run_gas_dos_testing(repo, skip_tools=True)

    def answer(name, q, state):
        owner_only = any("onlyOwner" in w for ws in state["arrayWriters"].values() for w in ws)
        if name == "growth":
            return 0.1 if owner_only else 0.9
        if name == "recovery":
            return 0.2
        return 2 if owner_only else 1      # the Score alone would put A first

    with jev.override_transport(StubTransport(answer)):
        res = gdt.run_gas_dos_testing(repo, skip_tools=True, output_dir=tmp_path / "out")
    assert len(res["hotspots"]) == len(plain["hotspots"])
    assert _locations(res) == _locations(plain)
    files = [h["file"] for h in res["hotspots"]]
    assert max(i for i, f in enumerate(files) if f == "src/B.sol") < min(
        i for i, f in enumerate(files) if f == "src/A.sol")
    owner = next(h for h in res["hotspots"] if h["file"] == "src/A.sol")
    assert owner["jev"]["growth"]["jevProbability"] < jd.GAS_GROWTH_TAU
    assert owner["severity"] == "high"
    heuristic = {(h["file"], h["line"], h["kind"]): h["severity"] for h in plain["hotspots"]}
    assert owner["jev"]["severity"]["heuristicValue"] == heuristic[
        (owner["file"], owner["line"], owner["kind"])]
    assert owner["jev"]["severity"]["jevDecisionId"] in _ids(tmp_path / "out")


# ── 5.14: divergence cause, equivalent mutants ───────────────────────────────

from audit_core.models import (  # noqa: E402
    InvariantKillRate,
    MutantKill,
    MutationResults,
    MutationSurvivor,
)
from audit_core.models import Mutant as MutantRow  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import invariant_kill_rate as ikr  # noqa: E402
from audit_core.phases.p5_dynamic_analysis import mutation_testing as mt  # noqa: E402

_KR_DISCHARGE = {"status": "run", "verdicts": [
    {"id": "INV-1", "verdict": "tautology", "note": "holds for every uint"},
    {"id": "INV-2", "verdict": "contingent"},
    {"id": "INV-3", "verdict": "contingent"},
]}
_KILLS = {"INV-1": 2, "INV-2": 0, "INV-3": 4}
_UNKILLED = [MutantKill(mutantId="M-9", file="src/V.sol", line=7, operator="ROR",
                        snippet="a < b", status="survived")]


def _checks() -> list:
    return ikr.cross_check_discharge(_KR_DISCHARGE, _KILLS, scored=6)


def test_divergence_without_key_is_byte_identical(tmp_path):
    plain = InvariantKillRate(dischargeCrossCheck=_checks()).to_dict()
    checks = _checks()
    ikr.jev_divergence_causes(checks, _KR_DISCHARGE, _UNKILLED, output_dir=tmp_path)
    assert json.dumps(InvariantKillRate(dischargeCrossCheck=checks).to_dict()) == json.dumps(plain)


def test_each_divergence_gets_a_proposed_cause_and_stays_flagged(tmp_path):
    asked: list[str] = []

    def answer(name, q, state):
        asked.append(state["invariantId"])
        assert state["survivingMutants"][0]["mutantId"] == "M-9"
        return "discharge-wrong" if state["verdict"] == "tautology" else _choice(
            "kill-rate-wrong", 0.3)

    plain = _checks()
    checks = _checks()
    with jev.override_transport(StubTransport(answer)):
        ikr.jev_divergence_causes(checks, _KR_DISCHARGE, _UNKILLED, output_dir=tmp_path)
    assert sorted(asked) == ["INV-1", "INV-2"]          # INV-3 does not diverge
    assert [(c.invariantId, c.divergence, c.mutantsKilled, c.verdict) for c in checks] == [
        (c.invariantId, c.divergence, c.mutantsKilled, c.verdict) for c in plain]
    by = {c.invariantId: c for c in checks}
    assert by["INV-1"].proposedCause == "discharge-wrong"
    assert by["INV-1"].jev["proposedCause"]["jevDecisionId"] in _ids(tmp_path)
    assert by["INV-2"].proposedCause == "unknown"
    assert by["INV-3"].proposedCause == "" and not by["INV-3"].jev


_MUT_SRC = ("pragma solidity ^0.8.0;\ncontract V {\n"
            "  function f(uint a) public pure returns (uint) {\n"
            "    uint tmp = a + 1;\n    return tmp;\n  }\n}\n")


def _mutation_rows() -> tuple[list, list]:
    mutants = [MutantRow(id="M-1", file="src/V.sol", line=4, operator="LVR",
                         original="uint tmp = a + 1;", mutated="uint tmp2 = a + 1;",
                         snippet="uint tmp = a + 1;", status="survived")]
    survivors = [MutationSurvivor(id="M-1", file="src/V.sol", line=4, operator="LVR",
                                  snippet="uint tmp = a + 1;",
                                  reason="mutant not caught by the suite (test-adequacy gap)")]
    return mutants, survivors


def test_equivalent_mutant_without_key_is_byte_identical(tmp_path):
    mutants, survivors = _mutation_rows()
    plain = json.dumps(MutationResults(mutants=mutants, survivors=survivors).to_dict())
    mt.jev_equivalent_mutants(survivors, mutants, repo=tmp_path, output_dir=tmp_path)
    assert json.dumps(MutationResults(mutants=mutants, survivors=survivors).to_dict()) == plain


def test_a_renamed_local_reads_as_equivalent_and_still_survives(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.sol").write_text(_MUT_SRC)
    mutants, survivors = _mutation_rows()

    def answer(name, q, state):
        assert "function f" in state["function"]
        assert state["mutant"]["mutated"] == "uint tmp2 = a + 1;"
        return 0.95

    with jev.override_transport(StubTransport(answer)):
        mt.jev_equivalent_mutants(survivors, mutants, repo=tmp_path, output_dir=tmp_path)
    doc = MutationResults(mutants=mutants, survivors=survivors).to_dict()
    assert len(doc["survivors"]) == 1 and doc["mutants"][0]["status"] == "survived"
    s = doc["survivors"][0]
    assert s["equivalentMutant"] >= jd.EQUIVALENT_MUTANT_TAU
    assert s["jev"]["equivalentMutant"]["answer"] is True
    assert s["jev"]["equivalentMutant"]["jevDecisionId"] in _ids(tmp_path)
