"""Phase 6 Jev consumers: 6.1-6.11 and 6.14. (#3718)

Every consumer is tested both ways: with TYPESAFE_API_KEY unset (the suite's
default, see conftest) the artefact is exactly what the heuristics wrote, with
no `jev` key anywhere; with a stub transport the answer fills its field beside
the heuristic value and a decision id that resolves in jev-decisions.json.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.models import ExploitCandidate

# ── shared fixtures ─────────────────────────────────────────────────────────

_SOL = """// SPDX-License-Identifier: MIT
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


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Vault.sol").write_text(_SOL)
    return repo


def _line(name: str) -> int:
    for i, text in enumerate(_SOL.splitlines(), 1):
        if f"function {name}" in text:
            return i
    raise AssertionError(name)


FINDINGS = {"findings": [
    {"id": "F-001", "title": "The setter lets anyone change the fee",
     "file": "src/Vault.sol", "line": _line("setFee"), "severity": "high"},
    {"id": "F-002", "title": "Owner can sweep the vault balance",
     "file": "src/Vault.sol", "line": _line("sweep"), "severity": "medium"},
]}
ACTORS = {"actors": [
    {"name": "owner", "trustLevel": "trusted"},
    {"name": "user", "trustLevel": "untrusted"},
]}
SCOPE = {"target": {"framework": "foundry"}}
SURFACE = {"dependencies": [{"name": "Aave V3", "type": "lending"}]}


def _decisions(root: Path) -> dict[str, dict]:
    return {r["id"]: r for r in jev.load_decisions(root)}


def _no_jev_keys(obj) -> bool:
    text = json.dumps(obj)
    return '"jev"' not in text and "JEV-" not in text


def _prep_answer(name, q, state):
    """A stub reading the function body in the state, like the model would."""
    body = state.get("function", "") if isinstance(state, dict) else ""
    guarded = "onlyOwner" in body
    return {
        "classification": "privilege-escalation" if not guarded else "theft",
        "actor": "owner" if guarded else "anyone",
        "privilege": "trusted" if guarded else "untrusted",
        "pocWorth": 1 if guarded else 4,
        "flashLoan": 0.1,
    }.get(name)


def _run_prep(tmp_path: Path, scope: dict | None = None):
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        run_automated_exploit_prep,
    )

    repo = _repo(tmp_path)
    out = tmp_path / "audit-output" / "p6_exploit_development"
    return run_automated_exploit_prep(
        repo, FINDINGS, {}, ACTORS, {}, scope or SCOPE, SURFACE, output_dir=out,
    ), tmp_path / "audit-output"


# ── 6.1 / 6.2 / 6.3 / 6.4: exploit prep ────────────────────────────────────


def test_prep_no_key_is_unchanged(tmp_path):
    prep, root = _run_prep(tmp_path)
    d = prep.to_dict()
    assert _no_jev_keys(d)
    assert not (root / jev.DECISIONS_FILE).exists()
    first = d["candidates"][0]
    # The keyword guess: "set" maps to misconfiguration, as it always has.
    assert first["suggestedClassification"] == "misconfiguration"
    assert [c["sourceId"] for c in d["candidates"]] == ["F-001", "F-002"]


def test_prep_model_classification_actor_and_privilege(tmp_path):
    no_key, _ = _run_prep(tmp_path / "a")
    with jev.override_transport(StubTransport(_prep_answer)):
        prep, root = _run_prep(tmp_path / "b")
    by_src = {c.sourceId: c for c in prep.candidates}
    setter, sweep = by_src["F-001"], by_src["F-002"]

    # 6.1: not misconfiguration on the keyword "set" alone; the guess is kept.
    assert setter.suggestedClassification == "privilege-escalation"
    assert setter.jev["suggestedClassification"]["heuristicValue"] == "misconfiguration"
    # 6.2: an unguarded setter is anyone / untrusted, the onlyOwner one owner.
    assert setter.requiredActor == "anyone" and setter.privilegeFlag == "untrusted"
    assert sweep.requiredActor == "owner" and sweep.privilegeFlag == "trusted"
    assert "heuristicValue" in setter.jev["requiredActor"]
    assert prep.privilegePreScreen.trustedActorCandidates == 1
    assert prep.privilegePreScreen.untrustedActorCandidates == 1

    records = _decisions(root)
    for cand in prep.candidates:
        for key in ("suggestedClassification", "requiredActor", "privilegeFlag", "order"):
            did = cand.jev[key]["jevDecisionId"]
            assert did in records, key
    # 6.3: the set and the ids are identical; only the order may differ.
    assert {(c.id, c.sourceId) for c in prep.candidates} == \
        {(c.id, c.sourceId) for c in no_key.candidates}
    assert prep.candidates[0].sourceId == "F-001"  # scored "very likely"
    assert jev.validation_issues(root) == []


def test_low_confidence_classification_keeps_the_guess_and_records_unknown(tmp_path):
    def low(name, q, state):
        if name == "classification":
            return {"type": "choice", "choice": "theft", "confidence": 0.3,
                    "probabilities": {"theft": 0.3}}
        return None

    with jev.override_transport(StubTransport(low)):
        prep, _ = _run_prep(tmp_path)
    setter = next(c for c in prep.candidates if c.sourceId == "F-001")
    assert setter.suggestedClassification == "misconfiguration"
    assert setter.jev["suggestedClassification"]["value"] == "unknown"


def test_auditor_named_actor_is_never_replaced():
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        apply_actor_answers,
    )

    stub = StubTransport(lambda n, q, s: "anyone")
    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {"a": jev.Choice("?", ["anyone", "owner"])})
    cand = ExploitCandidate(id="C", requiredActor="admin")
    apply_actor_answers(cand, res.get("a"), None, auditor_set=True)
    assert cand.requiredActor == "admin" and "requiredActor" not in cand.jev


def test_order_keeps_unscored_slots_and_passing_first():
    from audit_core.phases.p6_exploit_development.automated_exploit_prep import (
        order_by_poc_worthiness,
    )

    stub = StubTransport(lambda n, q, s: {"lo": 0, "hi": 4}[n])
    with jev.override_transport(stub):
        res = jev.session(None).ask("s", {
            "lo": jev.Score("?", ["a", "b", "c", "d", "e"]),
            "hi": jev.Score("?", ["a", "b", "c", "d", "e"])})
    cands = [ExploitCandidate(id=i) for i in ("A", "B", "C")]
    scores = {"A": res.get("lo"), "C": res.get("hi")}
    assert [c.id for c in order_by_poc_worthiness(cands, scores)] == ["C", "B", "A"]
    cands = [ExploitCandidate(id=i) for i in ("A", "B", "C")]
    ordered = order_by_poc_worthiness(cands, scores, passing={"A"})
    assert [c.id for c in ordered] == ["A", "B", "C"]


def test_flash_loan_operator_false_vetoes_the_model(tmp_path):
    scope = {**SCOPE, "economics": {"flashLoanAvailable": False}}
    with jev.override_transport(StubTransport(lambda n, q, s: 0.99 if n == "flashLoan" else None)):
        prep, _ = _run_prep(tmp_path, scope)
    for cand in prep.candidates:
        assert "economicsTemplate.flashLoanAvailable" not in cand.jev


def test_flash_loan_model_fills_with_heuristic_kept(tmp_path):
    with jev.override_transport(StubTransport(_prep_answer)):
        prep, root = _run_prep(tmp_path)
    cand = prep.candidates[0]
    # The Aave dependency made the substring test say True; the model said no.
    rec = cand.jev["economicsTemplate.flashLoanAvailable"]
    assert rec["heuristicValue"] is True and cand.economicsTemplate.flashLoanAvailable is False
    assert rec["jevDecisionId"] in _decisions(root)


# ── 6.5 / 6.6 / 6.7: semi-automated validation ─────────────────────────────


def _prep_dict() -> dict:
    return {"candidates": [
        {"id": "CAND-001", "title": "The setter lets anyone change the fee",
         "sourceId": "F-001", "sourcePhase": "4.x",
         "suggestedClassification": "theft", "privilegeFlag": "untrusted",
         "economicsTemplate": {"tvlContext": "$1M"}},
        {"id": "CAND-002", "title": "Owner can sweep the vault balance",
         "sourceId": "F-002", "sourcePhase": "4.x",
         "suggestedClassification": "misconfiguration", "privilegeFlag": "trusted"},
    ]}


def _root_with_findings(tmp_path: Path) -> Path:
    root = tmp_path / "audit-output"
    (root / "p4_manual_review").mkdir(parents=True)
    (root / "p4_manual_review" / "findings.json").write_text(json.dumps(FINDINGS))
    return root


def _run_validation(tmp_path: Path):
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        run_semi_automated_validation,
    )

    repo = _repo(tmp_path)
    root = _root_with_findings(tmp_path)
    res = run_semi_automated_validation(
        repo, _prep_dict(), {"assumptions": ["admin is trusted"]}, SCOPE,
        output_dir=root / "p6_exploit_development", skip_tools=True)
    return res, root


def _validation_answer(name, q, state):
    if name.startswith("q"):
        return 0.9
    return {"repeatable": "repeatable-per-block", "exploitLikely": 0.95,
            "order": 3}.get(name)


def test_validation_no_key_is_unchanged(tmp_path):
    res, root = _run_validation(tmp_path)
    d = res.to_dict()
    assert _no_jev_keys(d)
    for cl in d["redTeamChecklists"]:
        for check in cl["checks"]:
            assert set(check) == {"question", "category", "relevant"}
    assert not (root / jev.DECISIONS_FILE).exists()


def test_validation_model_answers_every_check_and_counts_one_signal(tmp_path):
    base, _ = _run_validation(tmp_path / "a")
    with jev.override_transport(StubTransport(_validation_answer)):
        res, root = _run_validation(tmp_path / "b")
    records = _decisions(root)
    for cl in res.redTeamChecklists:
        for check in cl.checks:
            assert check.answer == "yes" and check.decisionId in records
            assert check.probability == 0.9
    # 6.6: repeatable is filled in the screen's own vocabulary, the class and
    # the label rule's value kept beside it; profitable never moves.
    for new, old in zip(res.incentiveScreens, base.incentiveScreens, strict=False):
        assert new.repeatable == "likely"
        assert new.jev["repeatable"]["value"] == "repeatable-per-block"
        assert new.jev["repeatable"]["heuristicValue"] == old.repeatable
        assert new.profitable == old.profitable
    # 6.7: one more signal, with its decision id; the count is otherwise the same.
    for new, old in zip(res.validatedCandidates, base.validatedCandidates, strict=False):
        assert new.confidenceSignals == old.confidenceSignals + 1
        assert new.jev["exploitLikely"]["jevDecisionId"] in records
        assert new.jev["exploitLikely"]["heuristicValue"] == old.confidenceSignals
        assert new.jev["order"]["jevDecisionId"] in records
    assert jev.validation_issues(root) == []


def _noul(p: float):
    stub = StubTransport(lambda n, q, s: p)
    with jev.override_transport(stub):
        return jev.session(None).ask("s", {"x": jev.Noul("?")}).get("x")


def _choice(label: str, options: list[str], confidence: float = 0.9):
    raw = {"type": "choice", "choice": label, "confidence": confidence,
           "probabilities": {label: confidence}}
    stub = StubTransport(lambda n, q, s: raw)
    with jev.override_transport(stub):
        return jev.session(None).ask("s", {"x": jev.Choice("?", options)}).get("x")


def test_triage_signal_never_downgrades_and_never_touches_poc_runs():
    from audit_core.models import (
        CompilationResult,
        EconomicsTemplate,
        IncentiveScreen,
        PocRun,
    )
    from audit_core.phases.p6_exploit_development.semi_automated_validation import (
        triage_candidates,
    )

    def cands():
        return [
            ExploitCandidate(
                id="A", suggestedClassification="theft", privilegeFlag="untrusted",
                pocScaffoldPath="test/A.t.sol",
                economicsTemplate=EconomicsTemplate(tvlContext="$1M")),
            ExploitCandidate(id="B", pocScaffoldPath="test/B.t.sol.scaffold"),
        ]

    comps = [CompilationResult(candidateId="A", compiled=True, status="compiled"),
             CompilationResult(candidateId="B", status="not-implemented")]
    incs = [IncentiveScreen(candidateId="A", profitable="likely")]
    runs = [PocRun(candidateId="A", status="passing"),
            PocRun(candidateId="B", status="not-implemented")]
    plain = triage_candidates(cands(), [], comps, incs, runs)
    # All seven heuristic signals on A: prove-worthy, and a "no" cannot move it.
    assert plain[0].confidenceSignals == 7 and plain[0].verdict == "prove-worthy"
    low = triage_candidates(cands(), [], comps, incs, runs,
                            jev_answers={"A": (_noul(0.0), None), "B": (_noul(0.0), None)})
    high = triage_candidates(cands(), [], comps, incs, runs,
                             jev_answers={"A": (_noul(1.0), None), "B": (_noul(1.0), None)})
    assert [v.verdict for v in low] == [v.verdict for v in plain]
    assert high[0].verdict == "prove-worthy"
    assert runs[1].status == "not-implemented" and runs[0].status == "passing"
    assert low[0].jev["exploitLikely"]["counted"] is False


# ── 6.8 / 6.9: manual exploit development ──────────────────────────────────


_NA_PREP = {"candidates": [
    # A substring carve-out: the class says "informational".
    {"id": "CAND-001", "title": "The setter lets anyone change the fee",
     "sourceId": "F-001", "suggestedClassification": "informational"},
    # A passing PoC with the same carve-out label: never N/A. (#3531)
    {"id": "CAND-002", "title": "Owner can sweep the vault balance",
     "sourceId": "F-002", "suggestedClassification": "informational"},
    # An N/A reason someone wrote: it stands whatever the model says.
    {"id": "CAND-003", "title": "Gas nit", "sourceId": "",
     "pocNotApplicableReason": "gas-only: no state an attacker can move"},
]}
_NA_VALIDATION = {
    "validatedCandidates": [
        {"candidateId": "CAND-001", "verdict": "discard"},
        {"candidateId": "CAND-002", "verdict": "discard"},
        {"candidateId": "CAND-003", "verdict": "discard"},
    ],
    "incentiveScreens": [
        {"candidateId": "CAND-001", "profitable": "unknown"},
        {"candidateId": "CAND-002", "profitable": "likely", "outcome": "destruction"},
    ],
    "pocRuns": [{"candidateId": "CAND-002", "status": "passing",
                 "path": "test/Sweep.t.sol"}],
}


def _run_6c(tmp_path: Path):
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        run_manual_exploit_development,
    )

    repo = _repo(tmp_path)
    root = _root_with_findings(tmp_path)
    res = run_manual_exploit_development(
        repo, _NA_PREP, _NA_VALIDATION, manual_findings=FINDINGS,
        output_dir=root / "p6_exploit_development")
    return {f.id: f for f in res.findings}, res, root


def test_6c_no_key_is_unchanged(tmp_path):
    by_id, res, root = _run_6c(tmp_path)
    assert _no_jev_keys(res.to_dict())
    assert by_id["CAND-001"].status == "not-applicable"
    assert by_id["CAND-001"].poc.notApplicableReason.startswith("classified 'informational'")
    assert by_id["CAND-002"].status == "proven"
    assert not (root / jev.DECISIONS_FILE).exists()


def test_6c_model_na_carries_a_decision_and_class_but_no_invented_text(tmp_path):
    answers = {"notApplicable": 0.95, "reasonClass": "informational",
               "outcome": "extraction"}
    with jev.override_transport(StubTransport(lambda n, q, s: answers.get(n))):
        by_id, res, root = _run_6c(tmp_path)
    records = _decisions(root)
    na = by_id["CAND-001"]
    assert na.status == "not-applicable"
    assert na.poc.notApplicableReason == ""  # the reason text is the agent's
    assert na.jev["notApplicable"]["jevDecisionId"] in records
    assert na.jev["notApplicable"]["reasonClass"] == "informational"
    # A passing PoC is proof, whatever the Noul says.
    assert by_id["CAND-002"].status == "proven"
    # The written reason stands, with the pre-score beside it.
    assert by_id["CAND-003"].status == "not-applicable"
    assert by_id["CAND-003"].poc.notApplicableReason.startswith("gas-only")
    assert "jevDecisionId" in by_id["CAND-003"].jev["notApplicable"]
    # 6.9: a blank outcome is filled; a set one is not.
    assert na.economics.outcome == "extraction"
    assert na.jev["economics.outcome"]["jevDecisionId"] in records
    assert by_id["CAND-002"].economics.outcome == "destruction"
    assert "economics.outcome" not in by_id["CAND-002"].jev
    assert jev.validation_issues(root) == []


def test_6c_below_threshold_the_candidate_stays_a_candidate(tmp_path):
    answers = {"notApplicable": 0.4, "reasonClass": "informational"}
    with jev.override_transport(StubTransport(lambda n, q, s: answers.get(n))):
        by_id, res, _ = _run_6c(tmp_path)
    assert "CAND-001" not in by_id
    assert "CAND-001" in {d.id for d in res.discarded}


def test_low_confidence_outcome_stays_blank():
    from audit_core.models import FindingEconomics
    from audit_core.phases.p6_exploit_development.manual_exploit_development import (
        apply_outcome_answer,
    )

    econ = FindingEconomics()
    entry = apply_outcome_answer(
        econ, _choice("extraction", ["extraction", "destruction", "transfer"], 0.4))
    assert econ.outcome == "" and entry["value"] == "unknown"


# ── 6.10: author-field proposals ───────────────────────────────────────────


_VF = {"findings": [
    {"id": "CAND-001", "title": "The setter lets anyone change the fee",
     "sourceId": "F-001", "classification": "privilege-escalation",
     "poc": {"file": "test/Fee.t.sol", "verified": True}},
    {"id": "CAND-002", "title": "Owner can sweep the vault balance",
     "sourceId": "F-002", "requiresBroken": ["invariant_feeBounded"],
     "invariantViolated": "invariant_balanceConserved"},
]}
_INVARIANTS = {"invariants": [
    {"id": "invariant_feeBounded", "description": "fee never exceeds 10%"},
    {"id": "invariant_balanceConserved", "description": "balance equals deposits"},
]}


def _prepare_authors(tmp_path: Path):
    from audit_core.phases.p6_exploit_development.author_proposals import (
        prepare_author_field_tasks,
    )

    repo = _repo(tmp_path)
    root = _root_with_findings(tmp_path)
    (root / "p2_threat_modeling").mkdir()
    (root / "p2_threat_modeling" / "invariants.json").write_text(json.dumps(_INVARIANTS))
    out = prepare_author_field_tasks(
        json.loads(json.dumps(_VF)), {}, output_dir=root / "p6_exploit_development",
        repo=repo)
    return {t["findingId"]: t for t in out["tasks"]}, out, root


def test_author_tasks_no_key_are_unchanged(tmp_path):
    tasks, out, root = _prepare_authors(tmp_path)
    assert _no_jev_keys(out) and all("proposal" not in t for t in tasks.values())
    assert not (root / jev.DECISIONS_FILE).exists()


def _author_answer(name, q, state):
    if name == "violated":
        return "invariant_feeBounded"
    return 0.1  # no invariant needs to be broken first


def test_author_proposal_fills_only_the_typed_blank_fields(tmp_path):
    with jev.override_transport(StubTransport(_author_answer)):
        tasks, out, root = _prepare_authors(tmp_path)
    records = _decisions(root)
    blank = tasks["CAND-001"]["proposal"]
    assert blank["invariantViolated"] == "invariant_feeBounded"
    # Never empty: the explicit decision, with a decision id per invariant.
    assert blank["requiresBroken"] == ["none (self-contained)"]
    per_inv = blank["jev"]["requiresBroken"]["perInvariant"]
    assert set(per_inv) == {"invariant_feeBounded", "invariant_balanceConserved"}
    assert all(v["jevDecisionId"] in records for v in per_inv.values())
    for prose in ("callSequence", "attackPath", "redTeamReason", "preconditions",
                  "rootCause", "impact"):
        assert prose not in blank
    # The agent already filled both typed fields on CAND-002: nothing proposed.
    assert "proposal" not in tasks["CAND-002"] or not {
        "invariantViolated", "requiresBroken"} & set(tasks["CAND-002"]["proposal"])
    assert jev.validation_issues(root) == []


def test_applied_proposal_carries_its_decision_ids_and_never_clobbers(tmp_path):
    from audit_core.phases.p6_exploit_development.author_proposals import (
        apply_author_field_proposals,
    )

    with jev.override_transport(StubTransport(_author_answer)):
        tasks, _, root = _prepare_authors(tmp_path)
    vf = json.loads(json.dumps(_VF))
    proposals = [
        {"findingId": "CAND-001", **tasks["CAND-001"]["proposal"]},
        {"findingId": "CAND-002", "requiresBroken": ["none (self-contained)"]},
    ]
    res = apply_author_field_proposals(vf, proposals)
    by_id = {f["id"]: f for f in res["validatedFindings"]["findings"]}
    assert by_id["CAND-001"]["requiresBroken"] == ["none (self-contained)"]
    assert "perInvariant" in by_id["CAND-001"]["jev"]["requiresBroken"]
    assert by_id["CAND-002"]["requiresBroken"] == ["invariant_feeBounded"]
    assert "jev" not in by_id["CAND-002"]


# ── 6.11: refutation proposals ─────────────────────────────────────────────


_TRIAGED = {"findings": [
    # The marker "documented" fires inside "not documented", which argues UP.
    {"id": "F-010", "severity": "High", "title": "Fee can be set to 100%",
     "justification": "This limit is not documented anywhere."},
    # A real benign argument, and a PoC that passed.
    {"id": "CAND-001", "severity": "Medium", "title": "The setter",
     "justification": "Griefing only, the attacker gains nothing."},
]}
_REF_VF = {"findings": [{"id": "CAND-001", "poc": {"verified": True}}]}


def _prepare_refutations(tmp_path: Path, test_results: dict | None = None):
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        prepare_refutation_tasks,
    )

    repo = _repo(tmp_path)
    root = _root_with_findings(tmp_path)
    out = prepare_refutation_tasks(
        _REF_VF, _TRIAGED, test_results or {},
        output_dir=root / "p6_exploit_development", repo=repo)
    return out, root


def test_refutation_tasks_no_key_are_unchanged(tmp_path):
    out, root = _prepare_refutations(tmp_path)
    assert _no_jev_keys(out)
    assert all("preScore" not in t for t in out["tasks"])
    # Today's marker pass: "not documented" is a candidate on the marker alone.
    assert {t["conclusionId"] for t in out["tasks"]} == {"F-010", "CAND-001"}
    assert not (root / jev.DECISIONS_FILE).exists()


def _refutation_answer(name, q, state):
    if name == "arguesDown":
        prose = json.dumps(state.get("prose", {}))
        return 0.1 if "not documented" in prose else 0.9
    return {"refuted": 0.9, "severity": 3}.get(name)


def test_refutation_model_filter_and_pre_score(tmp_path):
    with jev.override_transport(StubTransport(_refutation_answer)):
        out, root = _prepare_refutations(tmp_path)
    records = _decisions(root)
    by_id = {t["conclusionId"]: t for t in out["tasks"]}
    assert "F-010" not in by_id  # not a candidate on the marker alone
    assert out["jev"]["F-010"]["heuristicValue"] == "documented"
    assert out["jev"]["F-010"]["value"] is False
    task = by_id["CAND-001"]
    # A passing PoC is never marked refuted by the pre-score.
    assert "refuted" not in task["preScore"] and "refutedProbability" not in task["preScore"]
    assert task["preScore"]["proposedSeverity"] == "High"
    assert task["preScore"]["severity"]["jevDecisionId"] in records
    assert "refuted" not in task  # a pre-score is never a verdict
    assert jev.validation_issues(root) == []


def test_pre_scored_verdict_without_rationale_is_a_reopen_signal_only(tmp_path):
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        apply_refutation_verdicts,
    )

    res = apply_refutation_verdicts(
        [{"conclusionId": "F-010", "refuted": True, "jevDecisionId": "JEV-0123456789ab",
          "refutedProbability": 0.9},
         {"conclusionId": "F-011", "refuted": True, "rationale": "fee cap bypass"}],
        output_dir=tmp_path)
    assert [v["conclusionId"] for v in res["verdicts"]] == ["F-011"]
    assert [r["conclusionId"] for r in res["reopenSignals"]] == ["F-010"]
    plain = apply_refutation_verdicts(
        [{"conclusionId": "F-012", "refuted": False, "rationale": "holds"}],
        output_dir=tmp_path / "b")
    assert "reopenSignals" not in plain


def test_vacuous_green_reads_degraded_rows_as_undecided():
    from audit_core.phases.p6_exploit_development.refutation_proposals import (
        prepare_refutation_tasks,
    )

    def kinds(tr):
        return {t["kind"] for t in prepare_refutation_tasks({}, {}, tr)["tasks"]}

    assert "vacuous-green" in kinds({"testRuns": [{"tool": "forge", "result": "pass"}]})
    assert "vacuous-green" not in kinds(
        {"testRuns": [{"tool": "echidna", "result": "skipped"}]})
    assert "vacuous-green" not in kinds(
        {"testRuns": [{"tool": "forge", "result": "pass"}], "degraded": True})


# ── 6.14: governance token, trusted set, capabilities, parameter units ─────


_ECON_SOL = """pragma solidity ^0.8.20;
contract Fees {
    uint256 public governanceFee = 50;
    uint256 public constant LIQUIDATION_BONUS = 50;
    function take(uint256 x) external view returns (uint256) {
        return x * LIQUIDATION_BONUS / 10000;
    }
}
"""


def _run_modeling(tmp_path: Path, monkeypatch):
    from audit_core.phases.p6_exploit_development import economic_modeling as em

    monkeypatch.setattr(em, "resolve_live_prices", lambda scope: {
        "eth_price_usd": 3000.0, "gas_price_gwei": 30.0, "source": "default",
        "price_source": "default", "gas_source": "default"})
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Fees.sol").write_text(_ECON_SOL)
    root = tmp_path / "audit-output"
    fingerprint = {"contracts": ["governanceFee"], "category": "lending"}
    report = em.run_economic_modeling(
        repo, {}, {}, fingerprint, {}, {}, output_dir=root / "p6_exploit_development")
    return report, root


def _econ_answer(name, q, state):
    if name == "unit":
        return "bps"
    return {"governanceToken": 0.1, "trustedSet": 0.9, "gains": 0.05}.get(name)


def test_modeling_no_key_is_unchanged(tmp_path, monkeypatch):
    report, root = _run_modeling(tmp_path, monkeypatch)
    assert _no_jev_keys(report.to_dict())
    # The keyword answer: a contract named like governance reads as a surface.
    assert len(report.governanceAttackCost.vectors) == 3
    assert not (root / jev.DECISIONS_FILE).exists()


def test_governance_fee_is_not_a_governance_token_when_the_model_answers(tmp_path, monkeypatch):
    with jev.override_transport(StubTransport(_econ_answer)):
        report, root = _run_modeling(tmp_path, monkeypatch)
    assert report.governanceAttackCost.vectors == []
    rec = report.jev["governanceToken"]
    assert rec["heuristicValue"] is True and rec["value"] is False
    assert rec["jevDecisionId"] in _decisions(root)
    # The unit Choice re-bases a sourced parameter: 50 read as 50% by
    # magnitude is 50 bps by its declaration and use.
    (row,) = [r for r in report.jev["paramUnits"] if r["identifier"] == "LIQUIDATION_BONUS"]
    assert row["heuristicValue"] == "percent" and row["value"] == "bps"
    assert jev.validation_issues(root) == []


def test_fee_bps_of_10000_is_classed_bps():
    from audit_core.phases.p6_exploit_development.economic_modeling import (
        jev_param_unit_pass,
    )
    from audit_core.phases.p6_exploit_development.protocol_params import (
        SourcedParam,
        apply_unit,
    )

    prm = SourcedParam("feeBps", "10000", 10000.0, 1.0, "100%", "bps", "src/F.sol", 3)
    src = [("src/F.sol", "contract F {\n\n    uint256 feeBps = 10000;\n}\n")]

    def unit(name, q, state):
        return "bps" if "Bps" in state["identifier"] else "percent"

    with jev.override_transport(StubTransport(unit)):
        overrides, rows = jev_param_unit_pass(jev.session(None), src, [prm])
    assert overrides == {("src/F.sol", 3, "feeBps"): "bps"}
    assert rows[0]["value"] == "bps"
    assert apply_unit(10000.0, "bps") == (1.0, "bps")
    assert apply_unit(10000.0, "percent") == (100.0, "percent")


def test_ledger_rows_are_byte_identical_with_the_model(tmp_path):
    from audit_core.phases.p6_exploit_development.profitability_ledger import (
        run_profitability_ledger,
    )

    cfg = {"economics": {"trustedSets": [{"name": "validators", "setSize": 4,
                                          "corruptionCostUsd": 1000,
                                          "valueAtRiskUsd": 5000}]},
           "actors": [{"name": "governanceFee", "type": "variable"}]}
    plain = run_profitability_ledger({}, {}, cfg, repo=tmp_path, skip_tools=True,
                                     audit_root=tmp_path / "a")
    with jev.override_transport(StubTransport(_econ_answer)):
        model = run_profitability_ledger({}, {}, cfg, repo=tmp_path, skip_tools=True,
                                         audit_root=tmp_path / "b")
    assert _no_jev_keys(plain)
    for key in ("entries", "flaggedCount", "undeterminedCount", "notes",
                "coverageLimitations"):
        assert json.dumps(model[key]) == json.dumps(plain[key]), key
    rec = model["jev"]["trustedSet"]
    assert rec["advisory"] is True and rec["jevDecisionId"] in _decisions(tmp_path / "b")


def test_capability_veto_and_operator_params_are_never_asked(tmp_path):
    from audit_core.phases.p6_exploit_development.economic_paths import run_economic_paths

    fp = {"notes": "uses a flash loan from Aave", "dex": "uniswap spot price"}
    out_a = tmp_path / "a" / "p2_threat_modeling"
    out_b = tmp_path / "b" / "p2_threat_modeling"
    plain = run_economic_paths({}, fp, {"economics": {"poolDepthUsd": 1e6}}, [],
                               output_dir=out_a)
    with jev.override_transport(StubTransport(_econ_answer)):
        model = run_economic_paths({}, fp, {"economics": {"poolDepthUsd": 1e6}}, [],
                                   output_dir=out_b)
    assert _no_jev_keys(plain)
    caps = model["jev"]["capabilities"]
    assert caps["flash-loan"]["value"] is False and caps["flash-loan"]["heuristicValue"] is True
    assert "price-move" not in caps  # poolDepthUsd is the operator's input
    assert any("typed model judged" in n for n in model["coverageLimitations"])
    assert jev.validation_issues(tmp_path / "b") == []


def test_validate_rejects_an_answer_without_a_decision_id(tmp_path):
    from audit_core.validate import _check_red_team_answers

    p6 = tmp_path / "p6_exploit_development"
    p6.mkdir()
    ok = {"redTeamChecklists": [{"candidateId": "C", "checks": [
        {"question": "q", "category": "c", "relevant": True}]}]}
    (p6 / "exploit-validation.json").write_text(json.dumps(ok))
    assert _check_red_team_answers(tmp_path) == []
    bad = {"redTeamChecklists": [{"candidateId": "C", "checks": [
        {"question": "q", "category": "c", "relevant": True, "answer": "yes"}]}]}
    (p6 / "exploit-validation.json").write_text(json.dumps(bad))
    (issue,) = _check_red_team_answers(tmp_path)
    assert issue.severity == "error" and "decisionId" in issue.message
