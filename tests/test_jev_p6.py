"""Phase 6 typed-decision consumers (#3718, children #3797 to #3872).

Every test pins one of three things per issue: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called
and by comparing the artefact to the keyless one; (b) with a stub transport the
documented effect appears, and only that effect; (c) the issue's own
acceptance bullets. No test validates a stage by an expected finding
appearing: the stub decides every answer, so what is under test is where the
answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

from audit_core import jev
from audit_core.phases.p6_exploit_development import jev_p6
from tests import jev_p2_stub as stub

# The shared fixtures, bound by assignment so this module collects them.
_clean = stub._clean
keyed = stub.keyed
keyless = stub.keyless

# ── fixtures ───────────────────────────────────────────────────────────────

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    uint256 public fee;

    modifier onlyOwner() {
        require(msg.sender == owner, "not owner");
        _;
    }

    function setFee(uint256 f) external {
        fee = f;
    }

    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }
}
"""

FINDINGS = {"findings": [
    {"id": "F-001", "title": "The setter lets anyone change the fee",
     "description": "setFee has no access control, so anyone can set the fee",
     "severity": "high", "file": "src/Vault.sol", "line": 14},
    {"id": "F-002", "title": "Owner can sweep every balance",
     "description": "the owner can drain the vault through sweep",
     "severity": "medium", "file": "src/Vault.sol", "line": 18},
]}

ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "trusted"},
    {"name": "user", "trustLevel": "untrusted"},
]}

SCOPE = {"target": {"network": "ethereum"}}
SURFACE = {"dependencies": [{"name": "aave-v3-core", "type": "library"}]}


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "Vault.sol").write_text(VAULT)
    return repo


def _out(tmp_path: Path) -> Path:
    out = tmp_path / "audit" / "p6_exploit_development"
    out.mkdir(parents=True, exist_ok=True)
    return out


def _decisions(tmp_path: Path) -> dict[str, dict]:
    data = jev.load_decisions(tmp_path / "audit")
    return {d["id"]: d for d in data["decisions"]}


def _strip_model(obj):
    """*obj* without any ``jev`` key: what a keyless run would have written."""
    if isinstance(obj, dict):
        return {k: _strip_model(v) for k, v in obj.items() if k != "jev"}
    if isinstance(obj, list):
        return [_strip_model(v) for v in obj]
    return obj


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


# ── 6A: 6.1 class, 6.2 actor + privilege, 6.3 order, 6.4 flash loan ────────


def _prep(tmp_path, scope=None):
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    return run_automated_exploit_prep(
        _repo(tmp_path), copy.deepcopy(FINDINGS), {}, ACTORS, {},
        scope or SCOPE, SURFACE, output_dir=_out(tmp_path))


def _prep_rule(name, q, state):
    body = state.get("function", "") if isinstance(state, dict) else ""
    if name == "suggestedClassification":
        return ("privilege-escalation", 0.9) if "setFee" in body else ("trust-violation", 0.9)
    if name == "requiredActor":
        return ("owner", 0.9) if "onlyOwner" in body else ("anyone", 0.9)
    if name == "privilegeFlag":
        return ("trusted", 0.9) if "onlyOwner" in body else ("untrusted", 0.9)
    if name == "pocWorthiness":
        return 1.0 if "onlyOwner" in body else 4.0
    if name == "flashLoanAvailable":
        return 0.1
    return None


def test_prep_keyless_is_byte_identical(keyless, tmp_path):
    a = _prep(tmp_path).to_dict()
    assert "jev" not in _keys(a)
    assert not (tmp_path / "audit" / "jev-decisions.json").exists()
    # A second keyless run writes the same bytes.
    b = _prep(tmp_path).to_dict()
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_setter_finding_is_not_misconfiguration_on_the_word_set(keyed, tmp_path):
    keyed(_prep_rule)
    prep = _prep(tmp_path)
    by_src = {c.sourceId: c for c in prep.candidates}
    setter = by_src["F-001"]
    # The keyword table reads "set" as misconfiguration; the answer replaces it
    # and the guess stays beside it.
    rec = setter.jev["suggestedClassification"]
    assert setter.suggestedClassification == "privilege-escalation"
    assert rec["heuristicValue"] == "misconfiguration"
    recs = _decisions(tmp_path)
    for cand in prep.candidates:
        did = cand.jev["suggestedClassification"]["decisionId"]
        assert recs[did]["consumer"] == (
            f"p6_exploit_development/exploit-prep.json#candidates[{cand.id}]"
            ".suggestedClassification")


def test_actor_and_privilege_from_the_function_guard(keyed, tmp_path):
    keyed(_prep_rule)
    by_src = {c.sourceId: c for c in _prep(tmp_path).candidates}
    open_fn, owner_fn = by_src["F-001"], by_src["F-002"]
    assert open_fn.requiredActor == "anyone"
    assert open_fn.privilegeFlag == "untrusted"
    assert owner_fn.requiredActor == "owner"
    # The owner actor's trust came from actors.json, which the model never
    # replaces; it agrees here.
    assert owner_fn.privilegeFlag == "trusted"
    for c in (open_fn, owner_fn):
        assert "heuristicValue" in c.jev["requiredActor"]
        assert c.jev["requiredActor"]["decisionId"].startswith("JEV-")


def test_low_confidence_class_is_recorded_and_changes_nothing(keyed, tmp_path):
    keyed(lambda n, q, s: ("theft", 0.4) if n == "suggestedClassification" else None)
    prep = _prep(tmp_path)
    setter = next(c for c in prep.candidates if c.sourceId == "F-001")
    assert setter.suggestedClassification == "misconfiguration"
    assert setter.jev["suggestedClassification"]["answer"] == "theft"


def test_order_changes_but_the_set_and_ids_do_not(keyless, tmp_path, monkeypatch):
    off = _prep(tmp_path)
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    from tests.jev_p2_stub import Fake

    jev.set_transport(Fake(_prep_rule))
    on = _prep(tmp_path)
    assert sorted(c.id for c in on.candidates) == sorted(c.id for c in off.candidates)
    assert {c.id: c.title for c in on.candidates} == {c.id: c.title for c in off.candidates}
    # The open setter (Score 4) now leads the owner sweep (Score 1).
    assert [c.sourceId for c in on.candidates] == ["F-001", "F-002"]
    assert all("pocWorthiness" in c.jev for c in on.candidates)


def test_passing_poc_is_never_ordered_below_by_score(keyed, tmp_path):
    keyed(_prep_rule)
    out = _out(tmp_path)
    # A prior 6B run proved the owner sweep (CAND-002 in ingestion order).
    (out / "exploit-validation.json").write_text(json.dumps(
        {"pocRuns": [{"candidateId": "CAND-002", "status": "passing"}]}))
    prep = _prep(tmp_path)
    assert prep.candidates[0].id == "CAND-002"


def test_flash_loan_answer_replaces_the_substring_guess(keyed, tmp_path):
    keyed(_prep_rule)
    prep = _prep(tmp_path)
    econ = prep.candidates[0].economicsTemplate
    # "aave" in a dependency name read as available; the model says no.
    assert econ.flashLoanAvailable is False
    assert econ.jev["flashLoanAvailable"]["heuristicValue"] is True
    assert econ.jev["flashLoanAvailable"]["decisionId"].startswith("JEV-")


def test_operator_false_vetoes_the_model(keyed, tmp_path):
    fake = keyed(lambda n, q, s: 0.99 if n == "flashLoanAvailable" else None)
    scope = {**SCOPE, "economics": {"flashLoanAvailable": False}}
    prep = _prep(tmp_path, scope)
    for c in prep.candidates:
        assert c.economicsTemplate.flashLoanAvailable is False
        rec = c.economicsTemplate.jev["flashLoanAvailable"]
        assert "decisionId" not in rec and rec["vetoedBy"] == "operator"
    assert not any("flashLoanAvailable" in q for _s, q in fake.calls)


# ── 6B: 6.5 red-team answers, 6.6 repeatability, 6.7 triage signal ─────────


def _prep_dict(tmp_path) -> dict:
    """A keyless 6A artefact, plus p4 findings.json where 6B looks for code."""
    import os

    key = os.environ.pop(jev.API_KEY_ENV, None)
    try:
        prep = _prep(tmp_path).to_dict()
    finally:
        if key is not None:
            os.environ[jev.API_KEY_ENV] = key
    p4 = tmp_path / "audit" / "p4_manual_review"
    p4.mkdir(parents=True, exist_ok=True)
    (p4 / "findings.json").write_text(json.dumps(FINDINGS))
    return prep


def _validate(tmp_path, prep):
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    return run_semi_automated_validation(
        _repo(tmp_path), prep, {"assumptions": ["the owner is trusted"]}, SCOPE,
        output_dir=_out(tmp_path), skip_tools=True)


def _6b_rule(name, q, state):
    if name.startswith("redTeam_"):
        return 0.9 if "trusted" in q["instructions"] else 0.1
    if name == "repeatable":
        return ("one-shot", 0.9)
    if name == "provable":
        return 0.8
    if name == "verdictOrder":
        return 3.0
    return None


def test_validation_keyless_writes_no_answer_fields(keyless, tmp_path):
    ev = _validate(tmp_path, _prep_dict(tmp_path)).to_dict()
    keys = _keys(ev)
    assert not ({"answer", "probability", "decisionId", "jev"} & keys)


def test_every_check_is_answered_and_resolves(keyed, tmp_path):
    from audit_core.validate import validate_audit_output

    prep = _prep_dict(tmp_path)
    keyed(_6b_rule)
    ev = _validate(tmp_path, prep).to_dict()
    recs = _decisions(tmp_path)
    for cl in ev["redTeamChecklists"]:
        for check in cl["checks"]:
            assert check["answer"] in {"yes", "no", "unknown"}
            assert recs[check["decisionId"]]["consumer"].startswith(
                f"p6_exploit_development/exploit-validation.json#"
                f"redTeamChecklists[{cl['candidateId']}].checks[")
    report = validate_audit_output(tmp_path / "audit")
    assert not [i for i in report["issues"]
                if i["severity"] == "error" and "red-team" in i["message"]]


def test_validate_rejects_an_answer_without_a_decision_id(keyless, tmp_path):
    from audit_core.validate import validate_audit_output

    out = _out(tmp_path)
    (out / "exploit-validation.json").write_text(json.dumps({"redTeamChecklists": [
        {"candidateId": "CAND-001", "checks": [
            {"question": "q", "category": "c", "relevant": True},
            {"question": "q2", "category": "c", "relevant": True, "answer": "yes"},
        ]}]}))
    errors = [i for i in validate_audit_output(tmp_path / "audit")["issues"]
              if i["severity"] == "error" and "red-team" in i["message"]]
    assert len(errors) == 1 and errors[0]["path"] == "redTeamChecklists[0].checks[1]"


def test_repeatable_carries_a_decision_and_profitable_is_untouched(keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    prep = _prep_dict(tmp_path)
    off = _validate(tmp_path, prep).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(_6b_rule))
    on = _validate(tmp_path, prep).to_dict()
    assert [s["profitable"] for s in on["incentiveScreens"]] == \
        [s["profitable"] for s in off["incentiveScreens"]]
    for s in on["incentiveScreens"]:
        assert s["repeatable"] == "unlikely"
        assert s["jev"]["repeatable"]["repeatClass"] == "one-shot"
        assert s["jev"]["repeatable"]["decisionId"].startswith("JEV-")
    # Verdicts and signal counts are the keyless ones; the typed signal is
    # listed beside them with its decision id.
    assert [(v["verdict"], v["confidenceSignals"]) for v in on["validatedCandidates"]] == \
        [(v["verdict"], v["confidenceSignals"]) for v in off["validatedCandidates"]]
    for v in on["validatedCandidates"]:
        assert v["jev"]["signals"]["provable"]["decisionId"].startswith("JEV-")


def test_passing_and_not_implemented_runs_keep_their_verdicts(keyed, tmp_path):
    from audit_core.models import CompilationResult, ExploitCandidate, PocRun
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        jev_triage_signal,
        triage_candidates,
    )

    keyed(lambda n, q, s: 0.01 if n == "provable" else (0.0 if n == "verdictOrder" else None))
    cands = [ExploitCandidate(id="CAND-001", title="a", suggestedClassification="theft",
                              privilegeFlag="untrusted", pocScaffoldPath="x.t.sol"),
             ExploitCandidate(id="CAND-002", title="b", pocScaffoldPath="y.t.sol")]
    runs = [PocRun(candidateId="CAND-001", status="passing"),
            PocRun(candidateId="CAND-002", status="not-implemented")]
    comps = [CompilationResult(candidateId="CAND-001", compiled=True, status="compiled")]
    validated = triage_candidates(cands, [], comps, [], runs)
    before = [(v.verdict, v.confidenceSignals) for v in validated]
    jev_triage_signal(cands, [], validated, runs, repo=tmp_path, output_dir=_out(tmp_path))
    assert [(v.verdict, v.confidenceSignals) for v in validated] == before
    assert validated[0].verdict == "prove-worthy"
    assert runs[1].status == "not-implemented"
    assert all(v.jev["signals"]["provable"]["answer"] < 0.5 for v in validated)


# ── 6C: 6.8 N/A pre-score, 6.9 outcome ────────────────────────────────────

PREP_6C = {"candidates": [
    {"id": "CAND-001", "title": "drain via setFee", "sourceId": "F-001",
     "suggestedClassification": "theft", "pocScaffoldPath": ""},
    {"id": "CAND-002", "title": "owner sweep", "sourceId": "F-002",
     "suggestedClassification": "trust-violation",
     "pocNotApplicableReason": "trusted-admin power"},
    {"id": "CAND-003", "title": "proven drain", "sourceId": "F-001",
     "suggestedClassification": "theft"},
]}

VALIDATION_6C = {
    "validatedCandidates": [
        {"candidateId": "CAND-001", "verdict": "investigate"},
        {"candidateId": "CAND-002", "verdict": "discard"},
        {"candidateId": "CAND-003", "verdict": "discard"},
    ],
    "incentiveScreens": [
        {"candidateId": "CAND-001", "profitable": "likely"},
        {"candidateId": "CAND-002", "profitable": "unknown", "outcome": "transfer"},
    ],
    "pocRuns": [{"candidateId": "CAND-003", "status": "passing", "path": "t.sol"}],
}


def _promote(tmp_path):
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        promote_candidates,
    )

    return promote_candidates(
        copy.deepcopy(PREP_6C), copy.deepcopy(VALIDATION_6C), FINDINGS,
        _repo(tmp_path), output_dir=_out(tmp_path))


def test_6c_keyless_has_no_model_keys(keyless, tmp_path):
    from audit_core.models import ValidatedFindings

    findings, discarded = _promote(tmp_path)
    assert "jev" not in _keys(ValidatedFindings(findings=findings, discarded=discarded).to_dict())


def test_statuses_are_the_keyless_ones_and_na_carries_a_class(keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    off, _ = _promote(tmp_path)
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    # The model reads every candidate as N/A: it must not make one so.
    fake = Fake(lambda n, q, s: 0.99 if n == "notApplicable" else (
        ("informational", 0.9) if n == "naReasonClass" else (
            ("destruction", 0.9) if n == "outcome" else None)))
    jev.set_transport(fake)
    on, on_discarded = _promote(tmp_path)
    assert {f.id: f.status for f in on} == {f.id: f.status for f in off}
    by_id = {f.id: f for f in on}
    assert by_id["CAND-003"].status == "proven"
    assert "notApplicable" not in by_id["CAND-003"].jev
    na = by_id["CAND-002"]
    assert na.status == "not-applicable"
    assert na.poc.notApplicableReason == "trusted-admin power"
    assert na.jev["notApplicable"]["decisionId"].startswith("JEV-")
    assert na.jev["naReasonClass"]["answer"] == "informational"
    # The passing PoC was never asked the N/A question at all.
    for state, qs in fake.calls:
        if "proven drain" in json.dumps(state):
            assert "notApplicable" not in qs


def test_outcome_fills_only_a_blank(keyed, tmp_path):
    keyed(lambda n, q, s: ("destruction", 0.9) if n == "outcome" else None)
    findings, _ = _promote(tmp_path)
    by_id = {f.id: f for f in findings}
    filled = by_id["CAND-001"].economics
    assert filled.outcome == "destruction"
    assert filled.jev["outcome"]["decisionId"].startswith("JEV-")
    kept = by_id["CAND-002"].economics
    assert kept.outcome == "transfer" and "outcome" not in kept.jev


# ── 6.10 author-field proposals ────────────────────────────────────────────

VALIDATED_610 = {"findings": [
    {"id": "CAND-001", "title": "fee drain", "sourceId": "F-001",
     "classification": "theft", "poc": {"verified": True},
     "rootCause": "", "impact": "", "preconditions": [], "callSequence": [],
     "invariantViolated": "", "requiresBroken": [], "redTeamReason": ""},
    {"id": "CAND-002", "title": "sweep", "sourceId": "F-002",
     "classification": "trust-violation", "poc": {},
     "rootCause": "", "impact": "", "preconditions": [], "callSequence": [],
     "invariantViolated": "invariant_feeBounded",
     "requiresBroken": ["none (self-contained)"], "redTeamReason": ""},
]}

INVARIANTS_610 = [("invariant_feeBounded", "fee never exceeds 10%"),
                  ("invariant_solvent", "assets cover liabilities")]


def _author(tmp_path):
    from audit_core.phases.p6_exploit_development.author_proposals import (
        prepare_author_field_tasks,
    )

    return prepare_author_field_tasks(
        copy.deepcopy(VALIDATED_610), {}, output_dir=_out(tmp_path),
        repo=_repo(tmp_path), invariants=INVARIANTS_610)


def _610_rule(name, q, state):
    if name == "invariantViolated":
        return ("invariant_feeBounded", 0.9)
    if name.startswith("requiresBroken_"):
        return 0.1
    return None


def test_author_tasks_keyless_are_unchanged(keyless, tmp_path):
    tasks = _author(tmp_path)
    assert "jev" not in _keys(tasks)


def test_blank_requires_broken_gets_a_proposal_with_a_decision_per_invariant(keyed, tmp_path):
    keyed(_610_rule)
    tasks = {t["findingId"]: t for t in _author(tmp_path)["tasks"]}
    t1 = tasks["CAND-001"]
    assert t1["jev"]["proposal"] == {
        "invariantViolated": "invariant_feeBounded",
        "requiresBroken": [jev_p6.SELF_CONTAINED]}
    assert set(t1["jev"]["requiresBroken"]) == {i for i, _ in INVARIANTS_610}
    # CAND-002 already decided both typed fields: no typed question is asked.
    t2 = tasks["CAND-002"]
    assert "proposal" not in t2.get("jev", {})
    for t in tasks.values():
        prop = t.get("jev", {}).get("proposal", {})
        assert not ({"callSequence", "attackPath", "redTeamReason", "preconditions",
                     "rootCause", "impact"} & set(prop))


def test_unknown_answers_propose_no_requires_broken(keyed, tmp_path):
    keyed(lambda n, q, s: 0.5 if n.startswith("requiresBroken_") else _610_rule(n, q, s))
    t1 = next(t for t in _author(tmp_path)["tasks"] if t["findingId"] == "CAND-001")
    assert "requiresBroken" not in t1["jev"]["proposal"]


def test_apply_fills_blank_fields_with_their_records_and_never_clobbers(keyed, tmp_path):
    from audit_core.phases.p6_exploit_development.author_proposals import (
        apply_author_field_proposals,
        typed_proposals,
    )

    keyed(_610_rule)
    tasks = _author(tmp_path)
    validated = copy.deepcopy(VALIDATED_610)
    props = typed_proposals(tasks)
    # Point a proposal at the already-authored finding too: it must not land.
    props.append({"findingId": "CAND-002", "invariantViolated": "invariant_solvent",
                  "jev": {"invariantViolated": props[0]["jev"]["invariantViolated"]}})
    out = apply_author_field_proposals(validated, props, output_dir=_out(tmp_path))
    by_id = {f["id"]: f for f in out["validatedFindings"]["findings"]}
    assert by_id["CAND-001"]["requiresBroken"] == [jev_p6.SELF_CONTAINED]
    assert by_id["CAND-001"]["jev"]["invariantViolated"]["decisionId"].startswith("JEV-")
    assert by_id["CAND-002"]["invariantViolated"] == "invariant_feeBounded"
    assert "jev" not in by_id["CAND-002"]


# ── 6.11 refutation ────────────────────────────────────────────────────────

TRIAGED_611 = {"findings": [
    {"id": "F-001", "title": "fee bound", "severity": "high",
     "notes": "the fee cap is not documented anywhere"},
    {"id": "F-002", "title": "rounding dust", "severity": "high",
     "justification": "intended behaviour: dust stays in the vault"},
]}

VALIDATED_611 = {"findings": [{"id": "CAND-001", "sourceId": "F-002",
                               "poc": {"verified": True}}],
                 "discarded": []}


def _refute(tmp_path, test_results=None):
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        prepare_refutation_tasks,
    )

    return prepare_refutation_tasks(
        VALIDATED_611, TRIAGED_611, test_results or {}, output_dir=_out(tmp_path),
        repo=_repo(tmp_path))


def _611_rule(name, q, state):
    text = json.dumps(state)
    if name == "argument":
        return 0.05 if "not documented" in text else 0.95
    if name == "refuted":
        return 0.9
    if name == "proposedSeverity":
        return 3.0
    return None


def test_refutation_keyless_keeps_the_marker_pass(keyless, tmp_path):
    tasks = _refute(tmp_path)["tasks"]
    # "not documented" contains the marker "documented": today's behaviour.
    assert {t["conclusionId"] for t in tasks} == {"F-001", "F-002"}
    assert "jev" not in _keys(tasks)


def test_not_documented_is_not_a_candidate_when_the_model_answers(keyed, tmp_path):
    keyed(_611_rule)
    tasks = {t["conclusionId"]: t for t in _refute(tmp_path)["tasks"]}
    assert "F-001" not in tasks
    benign = tasks["F-002"]
    assert benign["kind"] == "benign-argument"
    assert benign["jev"]["candidate"]["heuristicValue"] == "intended behaviour"


def test_passing_poc_is_never_prescored_refuted(keyed, tmp_path):
    fake = keyed(_611_rule)
    tasks = {t["conclusionId"]: t for t in _refute(tmp_path)["tasks"]}
    # F-002 is the source of a poc-verified finding.
    assert "refuted" not in tasks["F-002"]["jev"]
    assert tasks["F-002"]["jev"]["proposedSeverity"]["decisionId"].startswith("JEV-")
    assert all("refuted" not in qs for st, qs in fake.calls if '"F-002"' in json.dumps(st)
               and "conclusion" in st)


def test_a_prescore_without_rationale_is_a_reopen_signal_only(keyless, tmp_path):
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        apply_refutation_verdicts,
    )

    rec = {"decisionId": "JEV-0000000000000000", "primitive": "noul",
           "answer": 0.9, "probability": 0.9}
    out = apply_refutation_verdicts(
        [{"conclusionId": "F-001", "refuted": True, "jev": {"refuted": rec}},
         {"conclusionId": "F-003", "refuted": True, "rationale": "the cap is unchecked"}],
        output_dir=_out(tmp_path))
    assert [v["conclusionId"] for v in out["verdicts"]] == ["F-003"]
    assert out["jev"]["reopenSignals"][0]["conclusionId"] == "F-001"


def test_degraded_rows_are_not_a_green_run(keyless, tmp_path):
    tr = {"testRuns": [{"tool": "echidna", "result": "skipped", "degraded": True}],
          "violations": []}
    tasks = _refute(tmp_path, tr)["tasks"]
    assert "vacuous-green" not in {t["kind"] for t in tasks}
    tr["testRuns"].append({"tool": "forge", "result": "pass"})
    tasks = _refute(tmp_path, tr)["tasks"]
    green = next(t for t in tasks if t["kind"] == "vacuous-green")
    assert green["context"]["tools"] == ["forge"]


# ── 6.12 chain role, edge filter, exclusion; 6.13 rank ─────────────────────


def _unrelated(n: int = 4) -> dict:
    """*n* findings that share one code token and nothing else."""
    classes = ["access-control", "theft", "oracle-abuse", "dos", "replay", "dilution"]
    return {"findings": [
        {"id": f"F{i}", "title": f"Issue {i} in Vault.sharedThing",
         "classification": classes[i % len(classes)], "severity": "high",
         "rootCause": f"Vault.sharedThing step{i} unrelated cause{i}",
         "poc": {"verified": True},
         "callSequence": [f"vault.sharedThing{i}()", "vault.sharedThing()"]}
        for i in range(n)]}


def _chains(tmp_path, validated):
    from audit_core.phases.p6_exploit_development.chained_exploit import (
        run_chained_exploit,
    )

    out = tmp_path / "audit"
    out.mkdir(parents=True, exist_ok=True)
    return run_chained_exploit(copy.deepcopy(validated), output_dir=out)


def test_chains_keyless_are_unchanged(keyless, tmp_path):
    a = _chains(tmp_path, _unrelated())
    b = _chains(tmp_path, _unrelated())
    assert "jev" not in _keys(a)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def test_edge_filter_is_a_strict_subset_and_never_writes_linkage(keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    off = _chains(tmp_path, _unrelated())
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(lambda n, q, s: 0.05 if n == "enables" else None))
    on = _chains(tmp_path, _unrelated())
    edges = on["jev"]["edges"]
    asked = {(e["from"], e["to"]) for e in edges}
    offered = {(e["from"], e["to"]) for e in edges if e["offered"]}
    # Every token-admitted pair was asked about, and the model removed them.
    assert len(asked) == 6 and offered < asked
    assert all(e["decisionId"].startswith("JEV-") for e in edges)
    assert off["chains"] and not on["chains"]
    for rec in _decisions(tmp_path).values():
        assert "linkage" not in rec["consumer"]
        assert "transition" not in rec["consumer"]


def test_validate_rejects_a_decision_consuming_linkage_verified(keyless, tmp_path):
    from audit_core.validate import validate_audit_output

    root = tmp_path / "audit"
    root.mkdir(parents=True, exist_ok=True)
    jev.record_decisions(root, [{
        "id": "JEV-aaaaaaaaaaaaaaaa", "phase": "p6", "question": "q", "name": "x",
        "primitive": "noul", "options": [], "levels": [], "answer": 0.9,
        "probability": 0.9, "probabilities": {}, "confidence": 0.8,
        "modelVersion": "m", "stateDigest": "d",
        "consumer": "p6_exploit_development/exploit-chains.json#chains[0].linkage.verified"}])
    errors = [i for i in validate_audit_output(root)["issues"]
              if i["severity"] == "error" and "linkage.verified" in i["message"]]
    assert len(errors) == 1


def test_an_assertion_of_the_bug_is_not_excluded_when_the_model_answers(
        keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    # The issue's own example, "irrefutable", does not match `\brefut\w*`
    # (no word boundary inside the word); "cannot be refuted" does, and says
    # the opposite of a refutation, which is the defect the Noul is for.
    validated = _unrelated(2)
    validated["findings"][0]["title"] = "Drain of Vault.sharedThing that cannot be refuted"
    off = _chains(tmp_path, validated)
    assert [n["id"] for n in off["excludedNodes"]] == ["F0"]
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(lambda n, q, s: 0.05 if n == "selfRefuted" else None))
    on = _chains(tmp_path, validated)
    assert "F0" not in [n["id"] for n in on["excludedNodes"]]
    assert on["jev"]["exclusion"]["F0"]["decisionId"].startswith("JEV-")


def test_rank_tie_break_never_lifts_over_verified_linkage_or_severity(keyed, tmp_path):
    from audit_core.exploit_chaining import severity_rank

    keyed(lambda n, q, s: 4.0 if n == "substantiation" and "F3" in json.dumps(s) else (
        0.0 if n == "substantiation" else None))
    res = _chains(tmp_path, _unrelated(6))
    keys = [((c.get("linkage") or {}).get("verified", 0), severity_rank(c["combinedSeverity"]))
            for c in res["chains"]]
    assert keys == sorted(keys, reverse=True)
    for c in res["chains"]:
        assert c["jev"]["substantiation"]["decisionId"].startswith("JEV-")


def test_frontier_detectability_keeps_its_proxy_label(keyed, tmp_path, reference_logos):
    from audit_core.phases.p6_exploit_development.exploit_frontier import (
        run_exploit_frontier,
    )

    keyed(lambda n, q, s: 1.0 if n == "detectability" else None)
    chains = {"chains": [{"id": "C-1", "title": "price push then drain",
                          "combinedSeverity": "critical",
                          "steps": [{"order": 1, "action": "swap", "role": "pivot"}]}]}
    ledger = {"entries": [{"assumption": "price push then drain",
                           "attackProfit": 10.0, "attackCost": 1.0, "confidence": "high"}]}
    root = tmp_path / "audit"
    res = run_exploit_frontier(chains, ledger, audit_dir=root).to_dict()
    entry = res["entries"][0]
    assert entry["detectabilityMeasured"] is False
    rec = entry["jev"]["detectability"]
    assert rec["label"].startswith("proxy")
    assert rec["heuristicValue"] == entry["detectability"]
    assert rec["decisionId"] in _decisions(tmp_path)


# ── 6.14 governance token, trusted set, capabilities, param units ──────────

LEDGER_VF = {"valueCustody": {"direct": [{"contract": "Vault"}], "external": []}}
LEDGER_CFG = {
    "economics": {"custodiedValueUsd": 1_000_000.0, "gasUnits": 200_000},
    "actors": [{"name": "validator set", "type": "validator"},
               {"name": "feeOperatorConfig", "type": "config"}],
}


def _ledger(tmp_path):
    from audit_core.phases.p6_exploit_development.profitability_ledger import (
        run_profitability_ledger,
    )

    return run_profitability_ledger(
        LEDGER_VF, None, copy.deepcopy(LEDGER_CFG), skip_tools=True,
        output_dir=_out(tmp_path))


def test_ledger_rows_are_identical_with_and_without_the_model(keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    off = _ledger(tmp_path)
    assert "jev" not in off
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(lambda n, q, s: 0.02 if n == "trustedSet" else None))
    on = _ledger(tmp_path)
    assert on["entries"] == off["entries"]
    assert (on["flaggedCount"], on["undeterminedCount"]) == \
        (off["flaggedCount"], off["undeterminedCount"])
    rec = on["jev"]["trustedSet"]
    assert rec["heuristicValue"] is True and rec["decisionId"].startswith("JEV-")


GOV_FP = {"contracts": ["GovernanceFeeVault"], "category": "vault"}


def _gov(tmp_path):
    from audit_core.phases.p6_exploit_development.economic_modeling import (
        analyze_governance_attack_cost,
    )

    repo = tmp_path / "gov"
    (repo / "src").mkdir(parents=True, exist_ok=True)
    (repo / "src" / "V.sol").write_text(
        "contract GovernanceFeeVault {\n    uint256 public governanceFee = 50;\n}\n")
    return analyze_governance_attack_cost(
        {}, GOV_FP, {}, {}, repo=repo, output_dir=_out(tmp_path))


def test_governance_fee_is_not_a_governance_token_when_the_model_answers(
        keyless, tmp_path, monkeypatch):
    from tests.jev_p2_stub import Fake

    off = _gov(tmp_path)
    assert off.vectors and not off.jev  # the keyword "govern" priced three vectors
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(lambda n, q, s: 0.03 if n == "governanceToken" else None))
    on = _gov(tmp_path)
    assert on.vectors == []
    assert on.jev["governanceToken"]["heuristicValue"] is True


def test_fee_bps_is_classed_bps_beside_the_magnitude_guess(keyed, tmp_path):
    from audit_core.phases.p6_exploit_development.protocol_params import (
        find_named_constants,
        jev_param_units,
    )

    keyed(lambda n, q, s: ("bps", 0.9) if n == "unit" else None)
    src = [("src/Fee.sol", "contract Fee {\n    uint256 public feeBps = 10000;\n"
                           "    uint256 public protocolFeeBps = 100;\n"
                           "    function f(uint256 x) external view returns (uint256) {\n"
                           "        return x * feeBps / 10000;\n    }\n}\n")]
    params = find_named_constants(src, lambda k: k.endswith("feebps"))
    before = [(p.identifier, p.fraction, p.basis) for p in params]
    units = jev_param_units(params, src, output_dir=_out(tmp_path),
                            consumer="p6_exploit_development/economic-modeling.json#x")
    assert [(p.identifier, p.fraction, p.basis) for p in params] == before
    by_ident = {k.split("@")[0]: v for k, v in units.items()}
    assert by_ident["feeBps"]["answer"] == "bps"
    assert by_ident["protocolFeeBps"]["answer"] == "bps"
    assert by_ident["protocolFeeBps"]["heuristicValue"] == "percent"


def test_capabilities_are_advisory(keyless, tmp_path, monkeypatch):
    from audit_core.phases.p6_exploit_development.economic_paths import run_economic_paths
    from tests.jev_p2_stub import Fake

    vf = {"valueCustody": {"direct": [{"contract": "Vault", "address": "0xabc"}]},
          "oracleRisks": {"spot": ["getAmountsOut used as a price"]}}
    econ = {"economics": {"flashLoanCapacityUsd": 50_000_000, "poolDepthUsd": 2_000_000,
                          "sinkCapacityUsd": 5_000_000, "priceSensitivity": 1.0}}
    finds = [{"id": "F1", "classification": "oracle-abuse", "title": "spot price"}]
    off = run_economic_paths(vf, {}, econ, finds, output_dir=_out(tmp_path))
    assert "jev" not in off
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Fake(lambda n, q, s: 0.02 if n == "gains" else None))
    on = run_economic_paths(vf, {}, econ, finds, output_dir=_out(tmp_path))
    assert _strip_model(on) == off
    caps = on["jev"]["capabilities"]
    assert {"flash-loan", "price-move", "extract"} <= set(caps)
