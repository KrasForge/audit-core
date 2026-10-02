"""Phase 5 typed-decision consumers (#3717, children #3725 to #3794).

Every test here pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called;
(b) with a stub transport the documented effect appears, and only that effect;
(c) the issue's own acceptance bullets. No test validates a stage by an
expected finding appearing: the stub decides the answer, so what is under test
is where the answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core import jev, jev_state

# ── stub transport ─────────────────────────────────────────────────────────


class Stub:
    """A transport whose answer per question name is set by the test.

    ``answers[name]`` is a value or ``callable(state, wire_question) -> value``:
    a float for a Noul (the probability), a label for a Choice (answered at
    0.9 confidence), a float level for a Score.
    """

    def __init__(self, answers: dict | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        out = {}
        for name, q in questions.items():
            spec = self.answers.get(name)
            if callable(spec):
                spec = spec(state, q)
            if q["type"] == "noul":
                out[name] = {"type": "noul", "noul": 0.5 if spec is None else float(spec)}
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label = labels[0] if spec is None else str(spec)
                conf = 0.9
                if isinstance(spec, tuple):
                    label, conf = spec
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
    yield
    jev.set_transport(None)
    jev_state.reset_memo()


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


def _decisions(root: Path) -> dict[str, dict]:
    data = json.loads((root / "jev-decisions.json").read_text())
    return {d["id"]: d for d in data["decisions"]}


def _walk_keys(obj) -> set[str]:
    keys: set[str] = set()
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.add(k)
            keys |= _walk_keys(v)
    elif isinstance(obj, list):
        for v in obj:
            keys |= _walk_keys(v)
    return keys


# ── 5.6 / 5.7 counterexample triage (#3750, #3754) ─────────────────────────

FORGE_FAILS = json.dumps({
    "test/Vault.t.sol:VaultTest": {
        "duration": "1s",
        "test_results": {
            "test_deposit()": {"status": "Failure",
                               "reason": "setUp() failed: EvmError: Revert",
                               "counterexample": None, "decoded_logs": []},
            "invariant_solvent()": {"status": "Failure",
                                    "reason": "assertion failed: 9 <= 10",
                                    "counterexample": {"calldata": "0x01"},
                                    "decoded_logs": []},
            "test_ok()": {"status": "Success", "reason": None,
                          "counterexample": None, "decoded_logs": []},
        },
    }
})


def _by_reason(state, q):
    text = json.dumps(state)
    if "setUp" in text:
        return "harness-setup"
    if "ghost_" in text:
        return "fee/donation-sink"
    return "real-breach"


def _collect(tmp_path: Path):
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        run_manual_dynamic_analysis,
    )

    out = tmp_path / "audit" / "p5_dynamic_analysis"
    out.mkdir(parents=True, exist_ok=True)
    (out / "forge-results.json").write_text(FORGE_FAILS)
    (out / "generic.json").write_text(json.dumps({
        "testRuns": [], "provenProperties": [],
        "violations": [{"property": "ghost_value_conservation", "method": "invariant-fuzz",
                        "tool": "forge", "counterexample": "fee taken on withdraw",
                        "severity": "high", "findingId": ""}],
    }))
    return run_manual_dynamic_analysis(tmp_path, {}, output_dir=out, skip_tools=True)


def test_triage_keyless_is_untouched(keyless, tmp_path):
    result = _collect(tmp_path).to_dict()
    keys = _walk_keys(result)
    assert "triageClass" not in keys and "jev" not in keys
    assert "proposedFindingId" not in keys
    assert not (tmp_path / "audit" / "jev-decisions.json").exists()


def test_triage_rows_and_status_identical_with_and_without_model(keyless, tmp_path, monkeypatch):
    off = _collect(tmp_path).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub({"triageClass": _by_reason}))
    on = _collect(tmp_path).to_dict()
    assert len(on["violations"]) == len(off["violations"])
    assert [v["severity"] for v in on["violations"]] == [v["severity"] for v in off["violations"]]
    assert [r["result"] for r in on["testRuns"]] == [r["result"] for r in off["testRuns"]]
    # Dropping the model-only keys gives back the keyless artifact exactly.
    for row in on["violations"] + on["testRuns"]:
        row.pop("triageClass", None)
        row.pop("jev", None)
    assert on == off


def test_every_violation_carries_a_class_and_a_resolving_decision(stub, tmp_path):
    stub.answers["triageClass"] = _by_reason
    result = _collect(tmp_path).to_dict()
    recs = _decisions(tmp_path / "audit")
    for v in result["violations"]:
        assert v["triageClass"] in {
            "real-breach", "harness-setup", "unrealistic-precondition",
            "assertion-bug", "fee/donation-sink", "unknown"}
        did = v["jev"]["triageClass"]["decisionId"]
        assert recs[did]["consumer"].startswith(
            "p5_dynamic_analysis/test-results.json#violations[")
    sink = next(v for v in result["violations"] if v["property"] == "ghost_value_conservation")
    assert sink["triageClass"] == "fee/donation-sink"
    assert sink["severity"] == "high"  # the class never moves the severity


def test_setup_revert_is_classed_harness_setup_and_stays_fail(stub, tmp_path):
    stub.answers["triageClass"] = _by_reason
    result = _collect(tmp_path)
    runs = {r.property: r for r in result.testRuns}
    assert runs["test_deposit()"].result == "fail"
    assert runs["test_deposit()"].triageClass == "harness-setup"
    assert runs["invariant_solvent()"].result == "fail"
    assert runs["invariant_solvent()"].triageClass not in ("", "harness-setup")
    assert runs["test_ok()"].triageClass == ""  # a pass is never asked about


def test_parse_forge_test_results_is_unchanged_by_the_model(stub):
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        parse_forge_test_results,
    )

    runs = parse_forge_test_results(FORGE_FAILS)
    assert [(r.property, r.result) for r in runs] == [
        ("test_deposit()", "fail"), ("invariant_solvent()", "fail"), ("test_ok()", "pass")]
    assert all(r.triageClass == "" and r.jev == {} for r in runs)
    assert stub.calls == []


def test_low_confidence_triage_lands_as_unknown(stub, tmp_path):
    stub.answers["triageClass"] = ("real-breach", 0.4)
    result = _collect(tmp_path)
    assert {v.triageClass for v in result.violations} == {"unknown"}


def test_stub_failures_never_reach_the_model(stub):
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import _to_violations

    rows = _to_violations([{"name": "invariant_x", "reason": "invariant_x not implemented"}])
    assert rows == []
    assert stub.calls == []


def test_halmos_rows_are_triaged_in_place(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import jev_p5
    from audit_core.phases.p5_dynamic_analysis.halmos_harness import _to_violations

    rows = _to_violations([{"name": "check_solvent", "counterexample": "x = 0"}])
    before = copy.deepcopy(rows)
    stub.answers["triageClass"] = "unrealistic-precondition"
    jev_p5.triage_dict_rows(rows, repo=tmp_path, output_dir=tmp_path,
                            consumer="p5_dynamic_analysis/test-results.json#violations(halmos)")
    assert rows[0]["triageClass"] == "unrealistic-precondition"
    assert {k: v for k, v in rows[0].items() if k not in ("triageClass", "jev")} == before[0]


def test_triage_state_carries_the_failing_test_body(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import jev_p5

    t = tmp_path / "test"
    t.mkdir()
    (t / "Inv.t.sol").write_text(
        "contract InvTest {\n  function invariant_solvent() public {\n"
        "    assertLe(a, b);\n  }\n}\n")
    state = jev_p5.counterexample_state(tmp_path, {"property": "invariant_solvent()",
                                                   "counterexample": "seq"})
    assert "assertLe(a, b)" in state["function"]
    assert state["failure"]["counterexample"] == "seq"


def test_two_instance_break_carries_the_triage_through():
    from audit_core.phases.p5_dynamic_analysis.two_instance_harness import (
        HARNESS_INVARIANTS,
        harness_violations,
    )

    prop = sorted(HARNESS_INVARIANTS)[0]
    manifest = {"status": "scaffolded", "assertedInvariants": ["CI-1"]}
    plain = {"violations": [{"property": prop, "counterexample": "c"}]}
    tagged = {"violations": [{"property": prop, "counterexample": "c",
                              "triageClass": "real-breach",
                              "jev": {"triageClass": {"decisionId": "JEV-x"}}}]}
    assert "triageClass" not in harness_violations(manifest, plain)[0]
    row = harness_violations(manifest, tagged)[0]
    assert row["triageClass"] == "real-breach"
    assert row["jev"]["triageClass"]["decisionId"] == "JEV-x"


# ── 5.10 violation-to-finding join proposal (#3773) ────────────────────────

def _findings():
    return {"findings": [
        {"id": "F-001", "title": "Vault can become insolvent after a fee-on-transfer deposit",
         "rootCause": "deposit credits the requested amount"},
        {"id": "F-002", "title": "Owner can pause forever"},
    ]}


def test_reworded_violation_gets_a_proposal_not_a_confirmation(stub, tmp_path):
    from audit_core.models import Violation
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        propose_finding_joins,
        update_findings_with_violations,
    )

    stub.answers["proposedFindingId"] = "F-001"
    viols = [Violation(property="invariant_solvent", tool="forge",
                       counterexample="deposit(fee token)")]
    findings = _findings()
    propose_finding_joins(findings, viols, output_dir=tmp_path)
    assert viols[0].proposedFindingId == "F-001"
    did = viols[0].jev["proposedFindingId"]["decisionId"]
    assert did in _decisions(tmp_path)
    updated = update_findings_with_violations(findings, viols)
    f1 = next(f for f in updated["findings"] if f["id"] == "F-001")
    assert "dynamicallyConfirmed" not in f1  # a proposal never confirms
    dyn = next(f for f in updated["findings"] if f["id"] == "DYN-001")
    assert dyn["dynamicallyConfirmed"] is True  # and never suppresses DYN-NNN
    assert dyn["proposedFindingId"] == "F-001"


def test_confirmed_set_identical_with_and_without_model(keyless, tmp_path, monkeypatch):
    from audit_core.models import Violation
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        propose_finding_joins,
        update_findings_with_violations,
    )

    def run():
        viols = [Violation(property="invariant_solvent", tool="forge"),
                 Violation(property="x", findingId="F-002", tool="forge")]
        f = _findings()
        propose_finding_joins(f, viols, output_dir=tmp_path)
        out = update_findings_with_violations(f, viols)
        return {x["id"] for x in out["findings"] if x.get("dynamicallyConfirmed")}, out

    off_ids, off = run()
    assert "proposedFindingId" not in _walk_keys(off) and "jev" not in _walk_keys(off)
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub({"proposedFindingId": "F-001"}))
    on_ids, _ = run()
    assert on_ids == off_ids


def test_id_matched_violation_is_not_asked(stub, tmp_path):
    from audit_core.models import Violation
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        propose_finding_joins,
    )

    propose_finding_joins(_findings(), [Violation(property="x", findingId="F-002")],
                          output_dir=tmp_path)
    assert stub.calls == []


def test_none_answer_writes_no_proposal(stub, tmp_path):
    from audit_core.models import Violation
    from audit_core.phases.p5_dynamic_analysis.manual_dynamic_analysis import (
        propose_finding_joins,
    )

    stub.answers["proposedFindingId"] = "none"
    v = Violation(property="unrelated")
    propose_finding_joins(_findings(), [v], output_dir=tmp_path)
    assert v.proposedFindingId == ""
    assert v.jev["proposedFindingId"]["answer"] == "none"


# ── 5.8 SMTChecker reachability, Certora vacuity (#3759) ───────────────────

SMT_SRC = (
    "pragma solidity ^0.8.0;\ncontract A {\n  uint x;\n"
    "  function dec(uint a) external {\n    x = x - a;\n  }\n}\n")


def _smt_result():
    from audit_core.phases.p5_dynamic_analysis import smtchecker as smt

    findings = [{"target": "underflow", "file": "A.sol", "line": 5,
                 "message": "Underflow happens here", "counterexample": "a = 1",
                 "code": "3944", "engine": "chc"}]
    return {"engine": "chc", "skippedReason": "", "findings": findings,
            "violations": smt._to_violations(findings)}


def test_smtchecker_annotation_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import smtchecker as smt

    (tmp_path / "A.sol").write_text(SMT_SRC)
    r = _smt_result()
    before = copy.deepcopy(r)
    smt.annotate_counterexamples(r, repo=tmp_path, output_dir=tmp_path)
    assert r == before
    assert smt.fold_into_static_analysis(None, r) == smt.fold_into_static_analysis(None, before)


def test_smtchecker_reachability_is_advisory(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import smtchecker as smt

    (tmp_path / "A.sol").write_text(SMT_SRC)
    stub.answers.update({"reachable": 0.15, "triageClass": "real-breach"})
    r = _smt_result()
    plain_run = smt.build_run(copy.deepcopy(r))
    smt.annotate_counterexamples(r, repo=tmp_path, output_dir=tmp_path)
    # one request carries both questions about the one function
    assert len(stub.calls) == 1 and set(stub.calls[0][1]) == {"triageClass", "reachable"}
    assert "x = x - a" in stub.calls[0][0]["function"]
    v = r["violations"][0]
    assert v["severity"] == "high" and v["triageClass"] == "real-breach"
    assert v["jev"]["reachable"]["state"] == "no"
    # build_run returns the same rows; the fold carries the probability beside them
    assert smt.build_run(r) == plain_run
    folded = smt.fold_into_static_analysis(None, r)
    row = folded["runs"][0]["findings"][0]
    assert row["severity"] == "high"
    assert row["jev"]["reachable"]["probability"] == pytest.approx(0.15)
    assert row["jev"]["reachable"]["decisionId"] in _decisions(tmp_path)


SPEC = """
rule solvent(env e) {
    require totalAssets() == 0;
    require totalAssets() > 5;
    assert totalSupply() <= totalAssets();
}

rule trivially_true(env e) {
    assert true;
}
"""


def test_certora_vacuity_names_are_unchanged_and_rows_get_a_probability(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import certora_spec as cs

    spec = tmp_path / "s.spec"
    spec.write_text(SPEC)
    names_before = cs.vacuous_rule_names(spec)
    rows = cs._to_proven(["solvent"])
    stub.answers["vacuous"] = 0.9
    cs.annotate_vacuity(rows, spec, repo=tmp_path, contract="Vault", output_dir=tmp_path)
    assert cs.vacuous_rule_names(spec) == names_before == {"trivially_true"}
    assert [r["property"] for r in rows] == ["solvent"]
    assert rows[0]["jev"]["vacuous"]["state"] == "yes"
    assert "require totalAssets() > 5" in stub.calls[0][0]["rule"]


def test_certora_vacuity_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis import certora_spec as cs

    spec = tmp_path / "s.spec"
    spec.write_text(SPEC)
    rows = cs._to_proven(["solvent"])
    before = copy.deepcopy(rows)
    cs.annotate_vacuity(rows, spec, repo=tmp_path, contract="Vault", output_dir=tmp_path)
    assert rows == before


# ── 5.9 same-observation merge hints (#3767) ───────────────────────────────

def _dyn_doc():
    return {
        "violations": [
            {"property": "invariant_solvent", "method": "invariant-fuzz", "tool": "forge",
             "counterexample": "[Sequence] deposit(1)", "severity": "high", "findingId": ""},
            {"property": "invariant_solvent", "method": "invariant-fuzz", "tool": "forge",
             "counterexample": "[Sequence] deposit(1)", "severity": "high", "findingId": ""},
            {"property": "invariant_solvent", "method": "symbolic", "tool": "halmos",
             "counterexample": "amount = 1", "severity": "high", "findingId": ""},
            {"property": "other", "method": "symbolic", "tool": "halmos",
             "counterexample": "y", "severity": "high", "findingId": ""},
        ],
        "testRuns": [], "provenProperties": [],
    }


def test_dedupe_removes_the_same_rows_with_and_without_hints(stub, tmp_path):
    from audit_core.dyn_dedupe import dedupe_dynamic_results, same_observation_hints

    stub.answers["sameObservation"] = 0.85
    plain = dedupe_dynamic_results(_dyn_doc())
    hinted = same_observation_hints(dedupe_dynamic_results(_dyn_doc()), output_dir=tmp_path)
    assert len(hinted["violations"]) == len(plain["violations"]) == 3
    a, b, c = hinted["violations"]
    assert a["jev"]["mergeHint"][0]["withIndex"] == 1
    assert b["jev"]["mergeHint"][0]["withIndex"] == 0
    assert "jev" not in c  # nothing shares its property
    assert a["jev"]["mergeHint"][0]["decisionId"] in _decisions(tmp_path)
    # a re-dedupe of the hinted document removes nothing more
    assert len(dedupe_dynamic_results(copy.deepcopy(hinted))["violations"]) == 3
    assert len(stub.calls) == 1


def test_merge_hints_keyless_is_untouched(keyless, tmp_path):
    from audit_core.dyn_dedupe import dedupe_dynamic_results, same_observation_hints

    doc = dedupe_dynamic_results(_dyn_doc())
    before = copy.deepcopy(doc)
    assert same_observation_hints(doc, output_dir=tmp_path) == before


# ── 5.1 / 5.2 invariant triage: test-worthiness, paraphrase, lane (#3725, #3728)

TEST_PREP = {"discoveredInvariants": [
    {"property": "totalSupply equals the sum of balances", "category": "accounting"},
    {"property": "TotalSupply equals the sum of balances", "category": "accounting"},
    {"property": "the sum of every balance is the total supply", "category": "accounting"},
    {"property": "only the owner can pause", "category": "authorization"},
]}


def _triage(output_dir=None):
    from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
        triage_invariants,
    )

    return triage_invariants(copy.deepcopy(TEST_PREP), {}, {}, output_dir=output_dir)


def _ws(rows):
    from audit_core.models import SuiteWorkspace

    return SuiteWorkspace(triagedInvariants=rows).to_dict()["triagedInvariants"]


def test_invariant_triage_keyless_is_untouched(keyless, tmp_path):
    rows = _ws(_triage(tmp_path))
    assert "jev" not in _walk_keys(rows)
    assert [r["verdict"] for r in rows] == ["test-worthy", "duplicate", "test-worthy",
                                            "test-worthy"]
    assert [r["assignedTo"] for r in rows] == ["5C.3", "", "5C.3", "5C.8"]


def _paraphrase(state, q):
    if "sum of every balance" in state["invariant"]:
        return "T0"
    return "none"


def test_paraphrase_is_a_proposal_and_exact_duplicate_is_not_asked(stub, tmp_path):
    stub.answers.update({"testWorthy": 0.92, "duplicateOf": _paraphrase,
                         "lane": ("5C.7", 0.95)})
    rows = _triage(tmp_path)
    off_verdicts = ["test-worthy", "duplicate", "test-worthy", "test-worthy"]
    assert [r.verdict for r in rows] == off_verdicts  # the verdict is never changed
    assert len(rows) == 4  # a paraphrase keeps both rows
    assert len(stub.calls) == 3  # the exact duplicate folded without a call
    assert rows[1].jev == {}
    para = rows[2].jev["duplicateOf"]
    assert para["answer"] == "T0" and para["proposedProperty"] == rows[0].property
    recs = _decisions(tmp_path)
    for i in (0, 2, 3):
        tw = rows[i].jev["testWorthy"]
        assert tw["heuristicValue"] == "test-worthy" and tw["state"] == "yes"
        assert recs[tw["decisionId"]]["consumer"] == (
            f"p5_dynamic_analysis/test-workspace.json#triagedInvariants[{i}].testWorthy")


def test_confident_lane_fills_and_keeps_the_lookup_beside_it(stub, tmp_path):
    stub.answers["lane"] = ("5C.7", 0.95)
    rows = _triage(tmp_path)
    assert rows[3].assignedTo == "5C.7"
    assert rows[3].jev["lane"]["heuristicValue"] == "5C.8"
    assert rows[1].assignedTo == ""  # the duplicate row is not given a lane


def test_low_confidence_lane_leaves_the_lookup(stub, tmp_path):
    stub.answers["lane"] = ("5C.7", 0.5)
    rows = _triage(tmp_path)
    assert [r.assignedTo for r in rows] == ["5C.3", "", "5C.3", "5C.8"]
    assert rows[0].jev["lane"]["answer"] == "5C.7"  # recorded, not applied


# ── 5.11 invariant to run matching (#3779) ─────────────────────────────────

def _agg(tmp_path):
    from audit_core.phases.p5_dynamic_analysis.semi_automated_testing import (
        aggregate_results,
    )

    out = tmp_path / "audit" / "p5_dynamic_analysis"
    out.mkdir(parents=True, exist_ok=True)
    (out / "campaign-results.json").write_text(json.dumps({
        "testRuns": [
            {"method": "invariant-fuzz", "tool": "forge",
             "property": "invariant_TotalSupply", "result": "pass"},
            {"method": "invariant-fuzz", "tool": "forge",
             "property": "invariant_backingCoversShares", "result": "pass"},
        ],
        "violations": [], "provenProperties": [],
    }))
    prep = {"discoveredInvariants": [
        {"property": "Total supply"},                       # exact key match
        {"property": "reserves always cover outstanding shares"},  # reworded
        {"property": "fees never exceed 10%"},              # untested
    ]}
    return aggregate_results(out, prep)


def _pick_run(state, q):
    return "invariant_backingCoversShares" if "reserves" in state["invariant"] else "none"


def test_run_matching_keyless_is_untouched(keyless, tmp_path):
    agg = _agg(tmp_path)
    assert agg["untestedInvariants"] == 2
    assert "jev" not in agg


def test_reworded_invariant_leaves_untested_with_a_decision(stub, tmp_path):
    stub.answers["run"] = _pick_run
    agg = _agg(tmp_path)
    assert agg["untestedInvariants"] == 1
    matches = agg["jev"]["invariantRunMatches"]
    asked = {m["invariant"] for m in matches}
    assert "Total supply" not in asked  # an exact-key match is never asked
    hit = next(m for m in matches if m["matched"])
    assert hit["run"] == "invariant_backingCoversShares"
    assert hit["decisionId"] in _decisions(tmp_path / "audit")
    miss = next(m for m in matches if not m["matched"])
    assert miss["invariant"] == "fees never exceed 10%" and miss["run"] == ""


def test_low_confidence_run_match_stays_untested(stub, tmp_path):
    stub.answers["run"] = ("invariant_backingCoversShares", 0.5)
    agg = _agg(tmp_path)
    assert agg["untestedInvariants"] == 2


# ── 5.3 consolidated ranking and same-property pairing (#3731) ─────────────

CONSOLIDATION_SOURCES = {
    "invariants": {
        "accounting": [
            {"id": "INV-A", "description": "totalAssets covers every share",
             "related": ["vault (contracts/Vault.sol)"]},
            {"id": "INV-B", "description": "fees accrue monotonically",
             "related": ["vault (contracts/Vault.sol)"]},
            {"id": "INV-C", "description": "the oracle price is never zero",
             "related": ["oracle (contracts/Oracle.sol)"]},
        ],
    },
    "untested_invariants": {"invariants": [
        {"id": "UI-001", "description": "a withdrawal can never leave shares unbacked",
         "source": "contracts/Vault.sol:88"},
    ]},
}


def _consolidate(tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import (
        run_consolidate_invariants,
    )

    out = tmp_path / "audit" / "p5_dynamic_analysis"
    out.mkdir(parents=True, exist_ok=True)
    return run_consolidate_invariants(tmp_path, copy.deepcopy(CONSOLIDATION_SOURCES),
                                      output_dir=out)


def _tiers(result):
    return [(e["evidence"], e["id"]) for e in result["invariants"]]


def test_consolidation_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_consolidation import build

    on_disk = _consolidate(tmp_path).to_dict()
    assert on_disk == build(copy.deepcopy(CONSOLIDATION_SOURCES)).to_dict()
    assert "jev" not in _walk_keys(on_disk)


def _priority(state, q):
    return {"totalAssets covers every share": 4.0}.get(state.get("description"), 1.0)


def _same(state, q):
    text = q["instructions"]
    ids = {i["id"]: i["description"] for i in state["invariants"]}
    descs = [d for k, d in ids.items() if k in text]
    return 0.92 if any("unbacked" in d for d in descs) and any(
        "covers every share" in d for d in descs) else 0.1


def test_order_changes_inside_a_tier_only(keyless, tmp_path, monkeypatch):
    off = _consolidate(tmp_path).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub({"priority": _priority}))
    on = _consolidate(tmp_path).to_dict()
    # same entries, same ids, same tier membership
    assert sorted(_tiers(on)) == sorted(_tiers(off))
    tier = lambda r: [e["evidence"] for e in r["invariants"]]  # noqa: E731
    assert tier(on) == tier(off)
    src = [e for e in on["invariants"] if e["evidence"] == "source-derived"]
    assert src[0]["description"] == "totalAssets covers every share"
    off_src = [e for e in off["invariants"] if e["evidence"] == "source-derived"]
    assert off_src[0]["description"] != "totalAssets covers every share"
    for e in on["invariants"]:
        assert e["jev"]["priority"]["primitive"] == "score"


def test_same_property_two_ways_yields_one_merge_proposal(stub, tmp_path):
    stub.answers["priority"] = 2.0
    # every same_* question is answered by the description match above
    original = stub.__call__

    def call(state, questions, model):
        raw = original(state, questions, model)
        for name, q in questions.items():
            if name.startswith("same_"):
                raw["answers"][name] = {"type": "noul", "noul": _same(state, q)}
        return raw

    jev.set_transport(call)
    result = _consolidate(tmp_path).to_dict()
    assert "jev" not in result  # the artifact's top level is the model's shape
    marked = [e for e in result["invariants"] if e.get("jev", {}).get("sameProperty")]
    assert len(marked) == 2  # the one proposal sits on both rows
    proposals = {r["decisionId"]: r for e in marked for r in e["jev"]["sameProperty"]}
    assert len(proposals) == 1
    (proposal,) = proposals.values()
    assert set(proposal["sourceIds"]) == {"INV-A", "UI-001"}
    assert set(proposal["ids"]) == {e["id"] for e in marked}
    # proposals only: nothing was merged
    assert len(result["invariants"]) == 4
    assert proposal["decisionId"] in _decisions(tmp_path / "audit")


# ── 5.4 derived-invariant fuzz priority (#3734) ────────────────────────────

VAULT_SRC = """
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


def _derive(output_dir):
    from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
        run_invariant_derivation,
    )

    return run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT_SRC)],
        value_flow={"tokenSurface": {"feeOnTransfer": True}}, output_dir=output_dir)


def test_derivation_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_derivation import _derive as core

    plain = core(Path("."), [("src/Vault.sol", VAULT_SRC)],
                 value_flow={"tokenSurface": {"feeOnTransfer": True}}).to_dict()
    assert _derive(tmp_path).to_dict() == plain
    assert "jev" not in _walk_keys(plain)


def test_fuzz_priority_reorders_but_keeps_the_set(keyless, tmp_path, monkeypatch):
    off = _derive(tmp_path).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    # Score the alphabetically last template highest: an order the template
    # severity would never produce.
    last = sorted(i["id"] for i in off["candidateInvariants"])[-1]
    last_desc = next(i["description"] for i in off["candidateInvariants"] if i["id"] == last)
    jev.set_transport(Stub({"fuzzPriority": lambda s, q: 4.0 if s["invariant"] == last_desc
                            else 0.0}))
    out = tmp_path / "audit" / "p5_dynamic_analysis"
    out.mkdir(parents=True)
    on = _derive(out).to_dict()
    assert sorted(i["id"] for i in on["candidateInvariants"]) == sorted(
        i["id"] for i in off["candidateInvariants"])
    assert on["candidateInvariants"][0]["id"] == last
    recs = _decisions(tmp_path / "audit")
    for inv in on["candidateInvariants"]:
        rec = inv["jev"]["fuzzPriority"]
        assert rec["heuristicValue"] == inv["severity"]
        assert recs[rec["decisionId"]]["consumer"].startswith(
            "p5_dynamic_analysis/invariant-derivation.json#candidateInvariants[")
    strip = [{k: v for k, v in i.items() if k != "jev"} for i in on["candidateInvariants"]]
    assert sorted(strip, key=lambda i: i["id"]) == sorted(
        off["candidateInvariants"], key=lambda i: i["id"])


# ── 5.5 contingent discharge pool order (#3737) ────────────────────────────

DISCHARGE = {"status": "run", "solver": "z3", "verdicts": [
    {"id": "taut", "expression": "target.balanceOf(a) <= target.totalSupply()",
     "verdict": "tautology", "degenerate": True},
    {"id": "c1", "expression": "target.totalAssets() >= target.totalSupply()",
     "verdict": "contingent", "degenerate": False},
    {"id": "never", "expression": "target.a() < target.a()",
     "verdict": "contradiction", "degenerate": True},
    {"id": "c2", "expression": "target.fees() <= target.totalAssets()",
     "verdict": "contingent", "degenerate": False},
    {"id": "kept", "expression": "target.x() == 1", "verdict": "unparsed",
     "degenerate": False},
]}
GATE_CANDIDATES = [(v["id"], v["expression"], f"desc {v['id']}") for v in DISCHARGE["verdicts"]]


def _gate(priorities=None):
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import gate_on_discharge

    return gate_on_discharge([(c, e) for c, e, _d in GATE_CANDIDATES], DISCHARGE,
                             priorities=priorities)


def test_contingent_scoring_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import score_contingent

    assert score_contingent(GATE_CANDIDATES, DISCHARGE, output_dir=tmp_path,
                            consumer="x") == {}
    assert _gate().to_dict() == _gate({}).to_dict()
    assert _gate().order() == (1, 3, 4)


def test_score_orders_only_the_contingent_pool(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import score_contingent

    stub.answers["priority"] = lambda s, q: 4.0 if s["id"] == "c2" else 1.0
    prios = score_contingent(
        GATE_CANDIDATES, DISCHARGE, output_dir=tmp_path,
        consumer="p5_dynamic_analysis/invariant-suite.json#dischargeGate.decisions")
    # only the contingent candidates were ever in a request
    assert set(prios) == {"c1", "c2"}
    assert {c[0]["id"] for c in stub.calls} == {"c1", "c2"}
    off, on = _gate(), _gate(prios)
    by = lambda g, kind: sorted(d.id for d in g.decisions if d.verdict == kind)  # noqa: E731
    for kind in ("tautology", "contradiction"):
        assert by(on, kind) == by(off, kind)
    assert [d.to_dict() for d in on.dropped] == [d.to_dict() for d in off.dropped]
    assert off.order() == (1, 3, 4)
    assert on.order() == (3, 1, 4)  # c2 before c1; the non-contingent tail unchanged
    for rec in _decisions(tmp_path).values():
        assert rec["consumer"].startswith(
            "p5_dynamic_analysis/invariant-suite.json#dischargeGate.decisions[c")


# ── 5.12 rounding beneficiary from the body (#3784) ────────────────────────

SETTLE_SRC = """pragma solidity ^0.8.20;
contract Pool {
    function _settle(uint256 debt, uint256 rate) public pure returns (uint256 owed) {
        // the amount the caller owes the protocol
        owed = mulDivUp(debt, rate, 1e18);
    }
}
"""


def _refdiff_vectors():
    from audit_core.phases.p5_dynamic_analysis.reference_differential import Observation

    onchain = [Observation("_settle", (10, 3), 1), Observation("_settle", (7, 1), 1)]
    exact = [Observation("_settle", (10, 3), 0), Observation("_settle", (7, 1), 1)]
    return onchain, exact


def _measured(divs):
    return [(d["function"], d["args"], d["onchain"], d["reference"], d["delta"],
             d["direction"]) for d in divs]


def test_rounding_credits_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.reference_differential import (
        credits_from_bodies,
        diff_vectors,
    )

    (tmp_path / "Pool.sol").write_text(SETTLE_SRC)
    on, ex = _refdiff_vectors()
    divs = diff_vectors(on, ex)
    assert credits_from_bodies(divs, repo=tmp_path, path="Pool.sol", output_dir=tmp_path) == {}
    assert divs[0].credits == "unknown" and divs[0].jev == {}


def test_settle_rounding_up_is_classed_protocol_from_its_body(stub, tmp_path):
    from audit_core.models import ReferenceDifferential
    from audit_core.phases.p5_dynamic_analysis.reference_differential import (
        credits_from_bodies,
        diff_vectors,
    )

    (tmp_path / "Pool.sol").write_text(SETTLE_SRC)
    stub.answers["credits"] = lambda s, q: (
        "protocol" if "mulDivUp" in s.get("function", "") else "undetermined")
    on, ex = _refdiff_vectors()
    plain = diff_vectors(on, ex)
    by_body = credits_from_bodies(plain, repo=tmp_path, path="Pool.sol", output_dir=tmp_path)
    divs = diff_vectors(on, ex, credits_by_function=by_body)
    assert divs[0].credits == "protocol"
    rec = divs[0].jev["credits"]
    assert rec["heuristicValue"] == "unknown" and rec["decisionId"] in _decisions(tmp_path)
    # the measured deltas are byte-identical with and without the model
    as_dict = lambda ds: ReferenceDifferential(divergences=list(ds)).to_dict()["divergences"]  # noqa: E731
    assert _measured(as_dict(divs)) == _measured(as_dict(plain))
    # the measured direction went into the state, beside the body
    assert "ceil" in json.dumps(stub.calls[0][0]["measuredRounding"])


def test_undetermined_or_unsure_keeps_the_name_based_answer(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.reference_differential import (
        credits_from_bodies,
        diff_vectors,
    )

    (tmp_path / "Pool.sol").write_text(SETTLE_SRC)
    stub.answers["credits"] = ("protocol", 0.5)
    on, ex = _refdiff_vectors()
    by_body = credits_from_bodies(diff_vectors(on, ex), repo=tmp_path, path="Pool.sol",
                                  output_dir=tmp_path)
    assert diff_vectors(on, ex, credits_by_function=by_body)[0].credits == "unknown"


# ── 5.13 gas/DoS hotspot order from growth and recovery (#3789) ────────────

GAS_SRC = """pragma solidity ^0.8.20;
contract Q {
    address public owner;
    address[] public admins;
    address[] public users;
    modifier onlyOwner() { require(msg.sender == owner); _; }
    function addAdmin(address a) external onlyOwner { admins.push(a); }
    function sweepAdmins() external {
        for (uint256 i = 0; i < admins.length; i++) { admins[i] = address(0); }
    }
    function join() external { users.push(msg.sender); }
    function sweepUsers() external {
        for (uint256 i = 0; i < users.length; i++) { users[i] = address(0); }
    }
}
"""


def _gas(tmp_path, output_dir=None):
    from audit_core.phases.p5_dynamic_analysis.gas_dos_testing import run_gas_dos_testing

    src = tmp_path / "src"
    src.mkdir(exist_ok=True)
    (src / "Q.sol").write_text(GAS_SRC)
    return run_gas_dos_testing(tmp_path, skip_tools=True, output_dir=output_dir)


def _loc(res):
    return sorted((h["file"], h["line"], h["kind"], h["id"]) for h in res["hotspots"])


def _growable_by_writer(state, q):
    return 0.1 if any("onlyOwner" in w for w in state.get("arrayWriters", [])) else 0.9


def test_gas_order_keyless_is_untouched(keyless, tmp_path):
    res = _gas(tmp_path)
    assert "jev" not in _walk_keys(res)


def test_owner_grown_loop_is_not_ordered_above_a_user_grown_one(keyless, tmp_path,
                                                                 monkeypatch):
    off = _gas(tmp_path)
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub({"growable": _growable_by_writer, "recoverable": 0.2,
                            "severity": 2.0}))
    out = tmp_path / "audit" / "p5_dynamic_analysis"
    out.mkdir(parents=True)
    on = _gas(tmp_path, output_dir=out)
    # same hotspots, same locations, same ids, same fixed grade
    assert _loc(on) == _loc(off)
    assert sorted((h["id"], h["severity"]) for h in on["hotspots"]) == sorted(
        (h["id"], h["severity"]) for h in off["hotspots"])
    loops = [h for h in on["hotspots"] if h["kind"] != "unbounded-growth"]
    admin = next(i for i, h in enumerate(on["hotspots"]) if "admins" in h["snippet"]
                 and h in loops)
    user = next(i for i, h in enumerate(on["hotspots"]) if "users" in h["snippet"]
                and h in loops)
    assert user < admin
    # ...where the regex order alone had put the owner-grown loop first
    off_idx = {h["id"]: i for i, h in enumerate(off["hotspots"])}
    assert off_idx[on["hotspots"][admin]["id"]] < off_idx[on["hotspots"][user]["id"]]
    admin_row = on["hotspots"][admin]
    assert admin_row["jev"]["growable"]["state"] == "no"
    assert admin_row["jev"]["severity"]["heuristicValue"] == admin_row["severity"]
    assert admin_row["jev"]["recoverable"]["decisionId"] in _decisions(tmp_path / "audit")


# ── 5.14 kill-rate vs discharge divergence, equivalent mutants (#3794) ─────

KR_DISCHARGE = {"status": "run", "verdicts": [
    {"id": "inv_taut", "expression": "x <= x", "verdict": "tautology", "degenerate": True},
    {"id": "inv_cont", "expression": "a >= b", "verdict": "contingent", "degenerate": False},
    {"id": "inv_ok", "expression": "c >= 0", "verdict": "contingent", "degenerate": False},
]}
KR_KILLS = {"inv_taut": 3, "inv_cont": 0, "inv_ok": 2}


def _kill_rate():
    from audit_core.models import InvariantKillRate, MutantKill
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import (
        cross_check_discharge,
    )

    return InvariantKillRate(
        status="run",
        dischargeCrossCheck=cross_check_discharge(KR_DISCHARGE, KR_KILLS, 10),
        unkilled=[MutantKill(mutantId="M1", file="src/V.sol", line=4, operator="ROR",
                             snippet="a > b", status="survived")])


def _kr_view(d):
    return [(r["invariantId"], r["verdict"], r["mutantsKilled"], r["divergence"], r["note"])
            for r in d["dischargeCrossCheck"]]


def test_divergence_explanation_keyless_is_untouched(keyless, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import explain_divergences

    plain = _kill_rate().to_dict()
    assert explain_divergences(_kill_rate(), KR_DISCHARGE, output_dir=tmp_path).to_dict() == plain
    assert "jev" not in _walk_keys(plain)


def test_each_divergence_carries_a_proposed_cause_and_nothing_else_moves(stub, tmp_path):
    from audit_core.phases.p5_dynamic_analysis.invariant_kill_rate import explain_divergences

    stub.answers["cause"] = "discharge-wrong"
    plain = _kill_rate().to_dict()
    on = explain_divergences(_kill_rate(), KR_DISCHARGE, output_dir=tmp_path).to_dict()
    assert _kr_view(on) == _kr_view(plain)  # same divergences, same kill counts
    for row in on["dischargeCrossCheck"]:
        if row["divergence"]:
            assert row["jev"]["cause"]["proposed"] == "discharge-wrong"
            assert row["jev"]["cause"]["decisionId"] in _decisions(tmp_path)
        else:
            assert "jev" not in row  # a consistent row is never asked about
    assert {c[0]["invariantId"] for c in stub.calls} == {"inv_taut", "inv_cont"}
    assert stub.calls[0][0]["survivingMutants"][0]["snippet"] == "a > b"


MUT_SRC = """pragma solidity ^0.8.20;
contract V {
    function f(uint256 a) external pure returns (uint256) {
        uint256 tmp = a + 1;
        return tmp;
    }
}
"""


def _survivor():
    from audit_core.models import Mutant, MutationSurvivor

    m = Mutant(id="M7", file="src/V.sol", line=4, operator="LVR",
               original="uint256 tmp = a + 1;", mutated="uint256 tmp2 = a + 1;",
               snippet="uint256 tmp = a + 1;", status="survived")
    s = MutationSurvivor(id="M7", file=m.file, line=m.line, operator=m.operator,
                         snippet=m.snippet,
                         reason="mutant not caught by the suite (test-adequacy gap)")
    return s, m


def test_equivalent_mutant_flag_keyless_is_untouched(keyless, tmp_path):
    from audit_core.models import MutationResults
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import flag_equivalent_mutants

    s, m = _survivor()
    flag_equivalent_mutants([s], [m], repo=tmp_path, output_dir=tmp_path)
    assert "jev" not in MutationResults(survivors=[s]).to_dict()["survivors"][0]


def test_renamed_local_reads_equivalent_and_stays_a_survivor(stub, tmp_path):
    from audit_core.models import MutationResults
    from audit_core.phases.p5_dynamic_analysis.mutation_testing import flag_equivalent_mutants

    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "V.sol").write_text(MUT_SRC)
    stub.answers["equivalent"] = lambda st, q: (
        0.93 if st["mutation"]["original"].replace("tmp", "tmp2") == st["mutation"]["mutated"]
        else 0.1)
    s, m = _survivor()
    flag_equivalent_mutants([s], [m], repo=tmp_path, output_dir=tmp_path)
    row = MutationResults(survivors=[s], survived=1).to_dict()
    assert row["survived"] == 1 and len(row["survivors"]) == 1
    assert row["survivors"][0]["jev"]["equivalent"]["state"] == "yes"
    assert "uint256 tmp = a + 1" in stub.calls[0][0]["function"]  # the enclosing body
