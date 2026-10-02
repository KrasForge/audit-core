"""Phase 7 typed-decision consumers (#3719, children #3724 to #3808).

Every test pins one of three things per row: (a) the keyless path is
untouched, asserted with a transport that fails the test if it is ever called;
(b) with a stub transport the documented effect appears, and only that effect;
(c) the issue's own acceptance bullets that a unit test can hold (the corpus
measurements cannot be, and are not pretended). No test validates a stage by an
expected finding appearing: the stub decides the answer, so what is under test
is where the answer lands and what it may not touch.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from audit_core import confidence, jev, jev_questions, jev_state
from audit_core.phases.p7_severity_triage import jev_p7
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    run_automated_severity_prep,
)
from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
    run_manual_severity_judgment,
)
from audit_core.phases.p7_severity_triage.semi_automated_calibration import (
    compute_chain_severity,
    run_semi_automated_calibration,
)
from audit_core.phases.p7_severity_triage.severity_proposals import (
    apply_severity_decisions,
    prepare_severity_decision_tasks,
)

# ── stub transport ─────────────────────────────────────────────────────────


class Stub:
    """A transport whose answer per question name is set by the test.

    ``answers[name]`` is a value, a ``(value, confidence)`` tuple, or
    ``callable(state, wire_question) -> either``. A Noul takes a probability;
    a Choice a label; a Score a level. Unset answers are undecided: a Noul at
    0.5, a Choice and a Score below the confidence bar, so a test only moves
    what it names.
    """

    def __init__(self, answers: dict | None = None) -> None:
        self.answers = answers or {}
        self.calls: list[tuple] = []

    def __call__(self, state, questions, model):
        self.calls.append((state, questions, model))
        out = {}
        for name, q in questions.items():
            spec = self.answers.get(name)
            if spec is None:
                for key, val in self.answers.items():
                    if key.endswith("*") and name.startswith(key[:-1]):
                        spec = val
            if callable(spec):
                spec = spec(state, q)
            conf = None
            if isinstance(spec, tuple):
                spec, conf = spec
            if q["type"] == "noul":
                out[name] = {"type": "noul", "noul": 0.5 if spec is None else float(spec)}
            elif q["type"] == "choice":
                labels = list(q["criteria"])
                label = labels[0] if spec is None else str(spec)
                c = (0.4 if spec is None else 0.9) if conf is None else conf
                probs = {lab: (c if lab == label else (1 - c) / max(1, len(labels) - 1))
                         for lab in labels}
                out[name] = {"type": "choice", "choice": label, "confidence": c,
                             "probabilities": probs}
            else:
                n = len(q["criteria"])
                level = 0.0 if spec is None else float(spec)
                c = (0.4 if spec is None else 0.9) if conf is None else conf
                top = min(n - 1, max(0, round(level)))
                probs = {str(i): (c if i == top else (1 - c) / max(1, n - 1)) for i in range(n)}
                out[name] = {"type": "score", "score": level, "confidence": c,
                             "probabilities": probs}
        return {"model": "jev-test-7", "usage": {}, "answers": out}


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


def _decisions(root: Path) -> dict[str, dict]:
    data = json.loads((root / "jev-decisions.json").read_text())
    return {d["id"]: d for d in data["decisions"]}


def _assert_ids_resolve(artifact: dict, root: Path) -> None:
    recs = _decisions(root)
    ids = list(jev.decision_ids_in(artifact))
    assert ids, "the keyed run must carry at least one decision id"
    for path, did in ids:
        assert did in recs, f"{path} -> {did} is not on the record"


def _of(state, title):
    return title in json.dumps(state)


# ── fixtures ───────────────────────────────────────────────────────────────

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;
    mapping(address => uint256) public bal;

    modifier onlyOwner() {
        require(msg.sender == owner, "owner");
        _;
    }

    function withdraw(uint256 amount) external {
        bal[msg.sender] -= amount;
        payable(msg.sender).transfer(amount);
    }

    function sweep(address to) external onlyOwner {
        payable(to).transfer(address(this).balance);
    }

    function setFee(uint256 fee) external onlyOwner {
        owner = address(uint160(fee));
    }
}
"""

F_THEFT = {
    "id": "CAND-001", "title": "Withdraw lets an attacker drain the vault",
    "classification": "theft", "severity": "high",
    "rootCause": "withdraw sends before checking the oracle price",
    "impact": "all deposits can be taken", "affectedCode": "src/Vault.sol:withdraw()",
    "preconditions": ["the oracle price is stale"],
}
F_BLANK = {
    "id": "CAND-002", "title": "Sweep rounding leaves dust",
    "classification": "", "severity": "",
    "rootCause": "sweep rounds the oracle balance down", "impact": "a few wei stay behind",
    "affectedCode": "src/Vault.sol:sweep()",
}
F_ODD = {
    "id": "CAND-003", "title": "Fee setter overwrites the owner slot",
    "classification": "storage-clash", "severity": "medium",
    "rootCause": "setFee writes owner", "impact": "the owner changes",
    "affectedCode": "src/Vault.sol:setFee()", "privilegeFlag": "trusted",
}

THREAT_MODEL = {
    "environmentAssumptions": [{
        "assumption": "the oracle price is never stale",
        "breakageConsequence": "positions can be drained",
        "enforcedInCode": False,
    }],
    "trustBoundaries": [],
    "topBugClasses": [],
}


@pytest.fixture
def repo(tmp_path):
    r = tmp_path / "repo"
    (r / "src").mkdir(parents=True)
    (r / "src" / "Vault.sol").write_text(VAULT)
    return r


def _out(tmp_path):
    d = tmp_path / "audit" / "p7_severity_triage"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _prep(repo, out, findings=None, *, platform="code4rena", threat_model=None):
    return run_automated_severity_prep(
        repo, {"findings": copy.deepcopy(findings or [F_THEFT, F_BLANK, F_ODD])}, {},
        {"engagement": {"platform": platform}},
        THREAT_MODEL if threat_model is None else threat_model,
        output_dir=out,
    ).to_dict()


def _row(prep: dict, fid: str) -> dict:
    return next(r for r in prep["findings"] if r["findingId"] == fid)


# ── (a) the keyless path, across every p7 producer ─────────────────────────


def test_keyless_7a_7b_7c_and_tasks_write_no_model_output(keyless, repo, tmp_path):
    out = _out(tmp_path)
    prep = _prep(repo, out)
    vf = {"findings": [F_THEFT, F_BLANK, F_ODD]}
    cal = run_semi_automated_calibration(repo, prep, vf, THREAT_MODEL, {},
                                         output_dir=out).to_dict()
    tri = run_manual_severity_judgment(repo, prep, cal, vf, THREAT_MODEL, {},
                                       output_dir=out).to_dict()
    tasks = prepare_severity_decision_tasks(prep, cal, triaged_findings=tri,
                                            output_dir=out, repo=repo)
    for art in (prep, cal, tri, tasks):
        keys = _walk_keys(art)
        assert "jev" not in keys
        assert "preScore" not in keys and "proposedDuplicateOf" not in keys
    assert not (tmp_path / "audit" / "jev-decisions.json").exists()
    assert not (tmp_path / "audit" / "jev-cache").exists()
    # The task order is the input order with the model off.
    assert [t["findingId"] for t in tasks["tasks"]] == ["CAND-001", "CAND-002", "CAND-003"]


def test_keyed_run_with_every_answer_undecided_matches_keyless(keyless, repo, tmp_path,
                                                               monkeypatch):
    """With every answer below the bar, nothing moves: only `jev` keys are added.

    Without a threat model: row 7.5 is the one row whose issue makes an
    undecided answer a decision ("no join is made below the bar"), which
    test_7_5_no_join_below_the_bar_means_no_signals_and_no_floor pins.
    """
    out = _out(tmp_path)
    tm: dict = {}
    off = _prep(repo, out, threat_model=tm)
    vf = {"findings": [F_THEFT, F_BLANK, F_ODD]}
    off_cal = run_semi_automated_calibration(repo, off, vf, tm, {},
                                             output_dir=out).to_dict()
    off_tri = run_manual_severity_judgment(repo, off, off_cal, vf, tm, {},
                                           output_dir=out).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub())
    on = _prep(repo, out, threat_model=tm)
    on_cal = run_semi_automated_calibration(repo, on, vf, tm, {},
                                            output_dir=out).to_dict()
    on_tri = run_manual_severity_judgment(repo, on, on_cal, vf, tm, {},
                                          output_dir=out).to_dict()

    def strip(obj):
        if isinstance(obj, dict):
            return {k: strip(v) for k, v in obj.items() if k != "jev"}
        if isinstance(obj, list):
            return [strip(v) for v in obj]
        return obj

    # 7.15 adds one rationale line beside an answered term; nothing else moves.
    for row in on["findings"]:
        row["confidence"]["rationale"] = [
            r for r in row["confidence"]["rationale"] if not r.startswith("jev=")]
    assert strip(on) == off
    assert strip(on_cal) == off_cal
    assert strip(on_tri) == off_tri


# ── 7.1 impact category (#3724) ────────────────────────────────────────────


def test_7_1_blank_category_filled_from_table(stub, repo, tmp_path):
    stub.answers["impactCategory"] = "insolvency"
    prep = _prep(repo, _out(tmp_path))
    row = _row(prep, "CAND-002")
    assert row["impactCategory"] == "Insolvency / bad debt"
    assert row["typicalSeverity"] == "High"  # from the deterministic table
    assert row["jev"]["impactCategory"]["heuristicValue"] == ""
    _assert_ids_resolve(prep, tmp_path / "audit")


def test_7_1_mapped_classification_never_asks(stub, repo, tmp_path):
    stub.answers["impactCategory"] = "insolvency"
    prep = _prep(repo, _out(tmp_path))
    asked = [q for s, q, _m in stub.calls if _of(s, F_THEFT["title"]) and "accessLevel" in q]
    assert asked and all("impactCategory" not in q for q in asked)
    assert _row(prep, "CAND-001")["impactCategory"] == "User fund theft (permissionless)"


def test_7_1_low_confidence_leaves_the_field_blank(stub, repo, tmp_path):
    stub.answers["impactCategory"] = ("insolvency", 0.5)
    row = _row(_prep(repo, _out(tmp_path)), "CAND-002")
    assert row["impactCategory"] == ""
    assert row["jev"]["impactCategory"]["answer"] == "insolvency"  # recorded, not used


def test_7_1_upstream_grade_still_seeds_the_typical_severity(stub, repo, tmp_path):
    stub.answers["impactCategory"] = "misconfiguration"
    odd = dict(F_ODD, privilegeFlag="")
    row = _row(_prep(repo, _out(tmp_path), [F_THEFT, F_BLANK, odd]), "CAND-003")
    assert row["impactCategory"] == "Misconfiguration risk"
    assert row["typicalSeverity"] == "Medium"  # the upstream grade, not the table's Low


# ── 7.2 / 7.3 access level and scope (#3727, #3729) ─────────────────────────


def test_7_2_confident_choice_replaces_keyword_guess(stub, repo, tmp_path):
    stub.answers["accessLevel"] = "privileged"
    row = _row(_prep(repo, _out(tmp_path)), "CAND-002")
    assert row["accessLevel"] == "privileged"
    assert row["jev"]["accessLevel"]["heuristicValue"] == "unknown"


def test_7_2_never_permissionless_below_the_bar(stub, repo, tmp_path):
    stub.answers["accessLevel"] = ("permissionless", 0.6)
    row = _row(_prep(repo, _out(tmp_path)), "CAND-002")
    assert row["accessLevel"] == "unknown"


def test_7_2_explicit_upstream_access_is_never_overridden(stub, repo, tmp_path):
    stub.answers["accessLevel"] = "permissionless"
    row = _row(_prep(repo, _out(tmp_path)), "CAND-003")
    assert row["accessLevel"] == "privileged"  # privilegeFlag: trusted
    assert row["jev"]["accessLevel"]["answer"] == "permissionless"


def test_7_2_and_7_3_go_in_one_request_with_the_body(stub, repo, tmp_path):
    stub.answers["scope"] = "single-user"
    row = _row(_prep(repo, _out(tmp_path)), "CAND-002")
    assert row["scope"] == "single-user"
    assert row["jev"]["scope"]["heuristicValue"] == "multi-user"
    reqs = [(s, q) for s, q, _m in stub.calls if "accessLevel" in q and _of(s, F_BLANK["title"])]
    assert len(reqs) == 1
    state, qs = reqs[0]
    assert "scope" in qs and "function sweep" in state.get("function", "")


def test_7_2_rubric_and_ceiling_read_the_field_unchanged(stub, repo, tmp_path):
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        apply_platform_rubric,
    )

    # The rubric is a pure function of the field; the model only moves its input.
    assert apply_platform_rubric("High", "privileged", "multi-user", "high", True,
                                 "theft", "code4rena")[0] == "Medium"
    stub.answers["accessLevel"] = "privileged"
    row = _row(_prep(repo, _out(tmp_path)), "CAND-001")
    # 7A's own privileged-theft rule reads the answered level as it read the
    # keyword one.
    assert row["impactCategory"] == "User fund theft (privileged)"


# ── 7.4 triage pre-fill (#3733) ────────────────────────────────────────────


def test_7_4_decisive_nouls_replace_set_membership(stub, repo, tmp_path):
    stub.answers["triage_permanent"] = lambda s, q: 0.9 if _of(s, F_BLANK["title"]) else 0.5
    stub.answers["triage_directTheft"] = lambda s, q: 0.1 if _of(s, F_THEFT["title"]) else 0.5
    prep = _prep(repo, _out(tmp_path))
    blank, theft = _row(prep, "CAND-002"), _row(prep, "CAND-001")
    assert blank["triagePreFill"]["permanent"] is True
    assert blank["jev"]["triagePreFill"]["permanent"]["heuristicValue"] is False
    assert theft["triagePreFill"]["directTheft"] is False
    assert theft["jev"]["triagePreFill"]["directTheft"]["heuristicValue"] is True


def test_7_4_realistic_is_never_asked_or_moved(stub, keyless, repo, tmp_path, monkeypatch):
    monkeypatch.delenv(jev.API_KEY_ENV, raising=False)
    off = _prep(repo, _out(tmp_path))
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub({"triage_*": 0.95}))
    on = _prep(repo, _out(tmp_path))
    for fid in ("CAND-001", "CAND-002", "CAND-003"):
        assert _row(on, fid)["triagePreFill"]["realistic"] == \
            _row(off, fid)["triagePreFill"]["realistic"]
        assert "realistic" not in _row(on, fid)["jev"]["triagePreFill"]


# ── 7.5 threat-model join and floor (#3738) ────────────────────────────────


def test_7_5_no_join_below_the_bar_means_no_signals_and_no_floor(stub, repo, tmp_path):
    stub.answers["threat_assumption_0"] = 0.5   # undecided: no join
    row = _row(_prep(repo, _out(tmp_path)), "CAND-001")
    assert row["impactFloor"] == ""
    assert row["triagePreFill"]["violatesAssumptions"] is False
    rec = row["jev"]["threatJoin"]["items"]["threat_assumption_0"]
    assert rec["joined"] is False and rec["heuristicValue"] is True  # the token join fired


def test_7_5_joined_item_floor_comes_from_the_score(stub, repo, tmp_path):
    stub.answers["threat_assumption_0"] = 0.9
    stub.answers["consequenceFloor"] = 0  # confident: contained
    row = _row(_prep(repo, _out(tmp_path)), "CAND-001")
    assert row["triagePreFill"]["violatesAssumptions"] is True
    assert row["impactFloor"] == ""
    floor = row["jev"]["threatJoin"]["floor"]
    assert floor["heuristicValue"] == "high" and floor["floor"] == ""


def test_7_5_severe_score_floors_at_high(stub, repo, tmp_path):
    stub.answers["threat_assumption_0"] = lambda s, q: 0.9 if _of(s, F_BLANK["title"]) else 0.1
    stub.answers["consequenceFloor"] = 2
    row = _row(_prep(repo, _out(tmp_path)), "CAND-002")
    assert row["impactFloor"] == "High"
    assert row["typicalSeverity"] == "High"  # max_severity, unchanged math


def test_7_5_calibration_reads_the_recorded_join(stub, repo, tmp_path):
    stub.answers["threat_assumption_0"] = 0.1
    out = _out(tmp_path)
    prep = _prep(repo, out)
    cal = run_semi_automated_calibration(
        repo, prep, {"findings": [F_THEFT, F_BLANK, F_ODD]}, THREAT_MODEL, {},
        output_dir=out).to_dict()
    warns = " ".join(next(c for c in cal["findings"]
                          if c["findingId"] == "CAND-001")["calibrationWarnings"])
    assert "Threat model:" not in warns


# ── 7.6 chain pairs (#3747) ────────────────────────────────────────────────

CHAIN_A = {"id": "C-A", "title": "Stale price read", "classification": "oracle-abuse",
           "severity": "medium", "rootCause": "getPrice ignores updatedAt",
           "impact": "price can be stale", "callSequence": ["Vault.withdraw"],
           "affectedCode": "src/Vault.sol:withdraw()"}
CHAIN_B = {"id": "C-B", "title": "Liquidation uses the price", "classification": "theft",
           "severity": "medium", "rootCause": "liquidate trusts getPrice",
           "impact": "collateral seized", "callSequence": ["Vault.withdraw"],
           "affectedCode": "src/Vault.sol:sweep()", "accessLevel": "permissionless"}


def test_7_6_noul_no_removes_a_token_edge(stub, repo, tmp_path):
    stub.answers["p*"] = 0.05
    out = _out(tmp_path)
    prep = _prep(repo, out, [CHAIN_A, CHAIN_B], threat_model={})
    cal = run_semi_automated_calibration(
        repo, prep, {"findings": [CHAIN_A, CHAIN_B]}, {}, {}, output_dir=out).to_dict()
    a = next(c for c in cal["findings"] if c["findingId"] == "C-A")
    assert a["chainDetection"]["isChained"] is False
    assert a["jev"]["chainDetection"]["C-B"]["heuristicValue"] is True
    assert _row(prep, "C-A")["triagePreFill"]["chainable"] is False
    _assert_ids_resolve(cal, tmp_path / "audit")


def test_7_6_undecided_keeps_the_token_verdict(keyless, repo, tmp_path, monkeypatch):
    out = _out(tmp_path)
    vf = {"findings": [CHAIN_A, CHAIN_B]}
    off_prep = _prep(repo, out, [CHAIN_A, CHAIN_B], threat_model={})
    off = run_semi_automated_calibration(repo, off_prep, vf, {}, {}, output_dir=out).to_dict()
    monkeypatch.setenv(jev.API_KEY_ENV, "k")
    jev.set_transport(Stub())
    on_prep = _prep(repo, out, [CHAIN_A, CHAIN_B], threat_model={})
    on = run_semi_automated_calibration(repo, on_prep, vf, {}, {}, output_dir=out).to_dict()
    assert [c["chainDetection"] for c in on["findings"]] == \
        [c["chainDetection"] for c in off["findings"]]


def test_7_6_chain_severity_math_is_not_touched():
    base = {"id": "A", "severity": "Medium", "classification": "theft",
            "accessLevel": "conditional"}
    other = {"id": "B", "severity": "Medium", "classification": "theft",
             "accessLevel": "permissionless"}
    assert compute_chain_severity(base, [other])[0] == "Critical"


# ── 7.7 coarse confidence signals (#3752) ──────────────────────────────────


def test_7_7_nouls_replace_the_coarse_signals(stub, repo, tmp_path):
    stub.answers["impactQuantified"] = 0.9
    stub.answers["rootCauseNamesPath"] = 0.1
    row = _row(_prep(repo, _out(tmp_path)), "CAND-001")
    cs = row["confidenceScore"]
    assert cs["impactQuantified"] is True and cs["rootCauseVerified"] is False
    assert row["jev"]["impactQuantified"]["heuristicValue"] is False
    assert row["jev"]["rootCauseNamesPath"]["heuristicValue"] is True


# ── 7.8 Cantina axes and hasFundLoss (#3758) ────────────────────────────────


def test_7_8_confident_scores_feed_the_cantina_grid(stub, repo, tmp_path):
    stub.answers["cantinaImpact"] = 0
    stub.answers["cantinaLikelihood"] = 0
    row = _row(_prep(repo, _out(tmp_path), platform="cantina"), "CAND-001")
    assert "Impact low × Likelihood low" in row["platformRubric"]["appliedRules"][0]
    assert row["jev"]["cantinaImpact"]["heuristicValue"] in ("high", "medium", "low")


def test_7_8_below_the_bar_no_axis_moves(stub, repo, tmp_path, monkeypatch):
    stub.answers["cantinaImpact"] = (0, 0.5)
    stub.answers["cantinaLikelihood"] = (0, 0.5)
    on = _row(_prep(repo, _out(tmp_path), platform="cantina"), "CAND-001")
    monkeypatch.delenv(jev.API_KEY_ENV)
    off = _row(_prep(repo, _out(tmp_path), platform="cantina"), "CAND-001")
    assert on["platformRubric"] == off["platformRubric"]
    assert on["jev"]["cantinaImpact"]["axis"] == "unknown"


def test_7_8_axes_not_asked_off_cantina(stub, repo, tmp_path):
    _prep(repo, _out(tmp_path), platform="code4rena")
    assert all("cantinaImpact" not in q for _s, q, _m in stub.calls)


def test_7_8_fund_loss_noul_gates_the_qa_demotion(stub, repo, tmp_path):
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        apply_platform_rubric,
    )

    base = ("Medium", "unknown", "multi-user", "low", False, "Loss of liveness (DoS)",
            "code4rena")
    assert apply_platform_rubric(*base)[0] == "QA"
    assert apply_platform_rubric(*base, inputs={"hasFundLoss": True})[0] == "Medium"


# ── 7.9 duplicate, known issue, cross-tier merge (#3774) ────────────────────


def test_7_9_choice_none_clears_the_closest_match(stub, repo, tmp_path):
    twin = dict(F_THEFT, id="CAND-009", title="Withdraw lets an attacker drain it")
    stub.answers["duplicateOf"] = "none"
    prep = _prep(repo, _out(tmp_path), [F_THEFT, twin])
    row = _row(prep, "CAND-001")
    dl = row["duplicateLikelihood"]
    assert dl["closestMatch"] == "" and dl["score"] > 0.5  # score kept, match withheld
    assert row["jev"]["duplicateLikelihood"]["duplicateOf"]["heuristicValue"]["closestMatch"]


def test_7_9_choice_never_sets_duplicate_of_or_record_kind(stub, repo, tmp_path):
    twin = dict(F_THEFT, id="CAND-009")
    stub.answers["duplicateOf"] = "c0"
    out = _out(tmp_path)
    prep = _prep(repo, out, [F_THEFT, twin])
    keys = _walk_keys([{k: v for k, v in r.items() if k != "jev"} for r in prep["findings"]])
    assert "duplicateOf" not in keys and "recordKind" not in keys


def test_7_9_known_issue_kept_only_on_a_yes(stub, repo, tmp_path):
    from audit_core.models import SeverityPrepFinding
    from audit_core.phases.p7_severity_triage.automated_severity_prep import (
        score_duplicate_likelihood,
    )

    prior = [dict(F_THEFT, id="OLD-1")]
    for i, (p, kept) in enumerate(((0.9, True), (0.5, False))):
        stub.answers["knownIssue"] = p
        jev.set_transport(stub)  # a fresh memo per answer
        spf = SeverityPrepFinding(findingId="CAND-001", title=F_THEFT["title"])
        score_duplicate_likelihood([spf], [F_THEFT], [], prior, engagement="e",
                                   repo=repo, output_dir=tmp_path / f"run{i}")
        assert bool(spf.duplicateLikelihood.priorEngagementRef) is kept
        assert "knownIssue" in spf.jev["duplicateLikelihood"]


def _rooted(fid, cause):
    return {"id": fid, "title": fid, "file": "src/Vault.sol", "function": "withdraw",
            "classification": "theft", "rootCause": cause, "severity": "high"}


def test_7_9_mechanism_judge_replaces_the_overlap_threshold(stub, repo, tmp_path):
    from audit_core.dedup import merge_findings_by_locus

    a = _rooted("F-1", "withdraw sends before the balance update")
    b = _rooted("F-2", "an unchecked external call lets reentry happen")
    other = dict(_rooted("F-3", "withdraw sends ether"), function="sweep")
    assert len(merge_findings_by_locus([dict(a), dict(b), dict(other)])) == 3
    stub.answers["same_*"] = 0.9
    fs = [dict(a), dict(b), dict(other)]
    judge = jev_p7.mechanism_judge(fs, repo=repo, output_dir=tmp_path / "audit")
    merged = merge_findings_by_locus(fs, mechanism_judge=judge)
    assert len(merged) == 2
    survivor = next(m for m in merged if m.get("mergedFrom"))
    assert survivor["jev"]["mechanismMerge"][0]["heuristicValue"] is False
    # The locus gate is untouched: F-3 (another function) was never asked about.
    assert all("F-3" not in json.dumps(s) for s, _q, _m in stub.calls)


def test_7_9_mechanism_judge_off_is_none(keyless):
    assert jev_p7.mechanism_judge([_rooted("F-1", "x y z")], repo=None, output_dir=None) is None


# ── 7.10 refuted, realism, design (#3780) ──────────────────────────────────


def _calibrate(repo, out, findings, prep_override=None):
    prep = _prep(repo, out, findings)
    for row in prep["findings"]:
        row.update((prep_override or {}).get(row["findingId"], {}))
    return run_semi_automated_calibration(
        repo, prep, {"findings": copy.deepcopy(findings)}, THREAT_MODEL, {},
        output_dir=out).to_dict()


def _escalating(stub):
    """The threat floor lifts the rubric above a Low upstream grade."""
    stub.answers["threat_assumption_0"] = 0.9
    stub.answers["consequenceFloor"] = 2


def test_7_10_refuted_noul_holds_a_record_the_regex_missed(stub, repo, tmp_path):
    f = dict(F_THEFT, severity="low", title="Withdraw path, argued safe")
    _escalating(stub)
    stub.answers["refuted"] = 0.95
    cal = _calibrate(repo, _out(tmp_path), [f])
    c = cal["findings"][0]
    assert c["severitySuggestion"] == "Low"
    assert c["jev"]["refuted"]["heuristicValue"] is False
    assert "status" not in c


def test_7_10_explicit_status_is_unaffected(stub, repo, tmp_path):
    f = dict(F_THEFT, severity="low", title="Withdraw path")
    _escalating(stub)
    stub.answers["refuted"] = 0.01
    cal = _calibrate(repo, _out(tmp_path), [f],
                     {"CAND-001": {"status": "refuted"}})
    assert cal["findings"][0]["severitySuggestion"] == "Low"
    assert all("refuted" not in q for _s, q, _m in stub.calls if "designDecision" in q)


def test_7_10_condition_realism_and_design(stub, repo, tmp_path):
    stub.answers["condition_0"] = "edge-case"
    stub.answers["designDecision"] = 0.9
    stub.answers["notByDesign"] = 0.05
    stub.answers["designIsVulnerability"] = 0.05
    c = _calibrate(repo, _out(tmp_path), [F_THEFT])["findings"][0]
    assert c["conditionAnnotation"]["conditionRealism"] == "edge-case"
    assert c["jev"]["conditionRealism"]["heuristicValue"] == "likely"
    assert c["designVsImpl"]["isDesignIssue"] is True
    assert c["jev"]["designVsImpl"]["heuristicValue"] is False


def test_7_10_unsettled_condition_keeps_the_keyword_verdict(stub, repo, tmp_path):
    stub.answers["condition_0"] = ("edge-case", 0.5)
    c = _calibrate(repo, _out(tmp_path), [F_THEFT])["findings"][0]
    assert c["conditionAnnotation"]["conditionRealism"] == "likely"


# ── 7.11 calibration-mistake predicates (#3785) ────────────────────────────


def test_7_11_noul_withholds_and_emits_warnings_only(stub, repo, tmp_path):
    rounding = dict(F_THEFT, title="Rounding in withdraw", severity="high")
    stub.answers["roundingSubDust"] = 0.05
    c = _calibrate(repo, _out(tmp_path), [rounding])["findings"][0]
    assert not any("sub-dust" in w for w in c["calibrationWarnings"])
    assert c["jev"]["calibrationMistakes"]["roundingSubDust"]["heuristicValue"] is True

    jev_state.reset_memo()
    stub.answers["roundingSubDust"] = 0.95
    plain = dict(F_THEFT, severity="high")
    c2 = _calibrate(repo, _out(tmp_path), [plain])["findings"][0]
    assert any("sub-dust" in w for w in c2["calibrationWarnings"])
    assert c2["severitySuggestion"] == c["severitySuggestion"]  # warnings never move it


def test_7_11_dos_recovery_reuses_the_shared_question(stub):
    from audit_core.jev_questions import DOS_RECOVERABLE

    assert jev_p7.mistake_questions()["dosRecoverable"] is DOS_RECOVERABLE


# ── 7.12 duration, record kind, duplicateOf (#3791) ─────────────────────────


def _triage(repo, out, findings):
    vf = {"findings": copy.deepcopy(findings)}
    prep = _prep(repo, out, findings)
    cal = run_semi_automated_calibration(repo, prep, vf, THREAT_MODEL, {},
                                         output_dir=out).to_dict()
    return prep, cal, run_manual_severity_judgment(
        repo, prep, cal, vf, THREAT_MODEL, {}, output_dir=out).to_dict()


def test_7_12_duration_choice_and_advisory_kind(stub, repo, tmp_path):
    stub.answers["duration"] = "temporary"
    stub.answers["recordKind"] = "scaffold-artifact"
    _p, _c, tri = _triage(repo, _out(tmp_path), [F_THEFT])
    tf = tri["findings"][0]
    assert tf["duration"] == "temporary"
    assert tf["jev"]["duration"]["heuristicValue"] == "permanent"
    assert tf["recordKind"] == "finding"  # advisory only
    assert tf["jev"]["recordKind"]["advisory"] is True


def test_7_12_proposed_duplicate_never_writes_duplicate_of(stub, repo, tmp_path):
    twin = dict(F_THEFT, id="CAND-009", title="Withdraw reworded",
                affectedCode="src/Vault.sol:withdraw2()")
    stub.answers["duplicateOf"] = lambda s, q: (
        "CAND-001" if "CAND-001" in q["criteria"] else "none")
    _p, _c, tri = _triage(repo, _out(tmp_path), [F_THEFT, twin])
    tf = next(f for f in tri["findings"] if f["id"] == "CAND-009")
    assert tf["jev"]["proposedDuplicateOf"]["proposedDuplicateOf"] == "CAND-001"
    assert tf["duplicateOf"] == "" and tf["recordKind"] == "finding"
    _assert_ids_resolve(tri, tmp_path / "audit")


# ── 7.13 assumption contradictions (#3796) ─────────────────────────────────


def test_7_13_noul_records_a_contradiction_the_words_miss(stub, repo, tmp_path):
    stub.answers["contradicts_*"] = 0.95
    _p, _c, tri = _triage(repo, _out(tmp_path), [F_THEFT])
    tf = tri["findings"][0]
    assert "contradicts assumption: the oracle price is never stale" in tf["conditions"]
    assert tf["jev"]["assumptionContradictions"]["0:0"]["heuristicValue"] is False


def test_7_13_never_moves_severity(stub, repo, tmp_path, monkeypatch):
    stub.answers["contradicts_*"] = 0.95
    _p, _c, on = _triage(repo, _out(tmp_path), [F_THEFT])
    monkeypatch.delenv(jev.API_KEY_ENV)
    _p, _c, off = _triage(repo, _out(tmp_path), [F_THEFT])
    assert on["findings"][0]["severity"] == off["findings"][0]["severity"]


# ── 7.14 the severity decision task (#3800) ────────────────────────────────


def test_7_14_tasks_carry_a_pre_score_least_certain_first(stub, repo, tmp_path):
    stub.answers["proposedSeverity"] = lambda s, q: (
        ("High", 0.95) if _of(s, F_THEFT["title"]) else ("Medium", 0.55))
    out = _out(tmp_path)
    prep, cal, tri = _triage(repo, out, [F_THEFT, F_BLANK])
    tasks = prepare_severity_decision_tasks(prep, cal, triaged_findings=tri,
                                            platform="code4rena", output_dir=out, repo=repo)
    order = [t["findingId"] for t in tasks["tasks"]]
    assert order == ["CAND-002", "CAND-001"]
    pre = tasks["tasks"][1]["context"]["preScore"]
    assert pre["proposedSeverity"] == "High"
    assert set(pre["tierProbabilities"]) == {"High", "Medium", "QA"}
    assert tasks["tasks"][0]["context"]["finding"]["rootCause"]  # the text is on the task
    _assert_ids_resolve(tasks, tmp_path / "audit")


def test_7_14_apply_never_writes_final_severity_from_the_pre_score(stub, repo, tmp_path):
    stub.answers["proposedSeverity"] = "High"
    out = _out(tmp_path)
    prep, cal, tri = _triage(repo, out, [F_THEFT])
    prepare_severity_decision_tasks(prep, cal, triaged_findings=tri, output_dir=out,
                                    repo=repo)
    applied = apply_severity_decisions(copy.deepcopy(tri), {"proposals": []})
    assert all("finalSeverity" not in f for f in applied["triagedFindings"]["findings"])


def test_7_14_keyless_tasks_carry_the_text_and_no_pre_score(keyless, repo, tmp_path):
    out = _out(tmp_path)
    prep, cal, tri = _triage(repo, out, [F_THEFT])
    tasks = prepare_severity_decision_tasks(prep, cal, triaged_findings=tri,
                                            output_dir=out, repo=repo)
    t = tasks["tasks"][0]
    assert t["context"]["finding"]["rootCause"] == F_THEFT["rootCause"]
    assert "preScore" not in t["context"] and "jev" not in t


# ── 7.15 the calibrated-confidence term (#3808) ────────────────────────────

FINDING = {"id": "X", "origin": "manual", "poc": {"file": "t.sol"}}


def test_7_15_absent_decision_is_byte_identical():
    a = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True)
    b = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True, jev_p=None)
    assert a == b


def test_7_15_ships_unweighted():
    assert confidence.JEV_WEIGHT == 0.0
    a = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True)
    b = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True, jev_p=0.01)
    assert (a.value, a.band) == (b.value, b.band)
    assert b.rationale[-1].startswith("jev=unobserved")


def test_7_15_weighted_term_joins_the_mean_and_strong_count(monkeypatch):
    monkeypatch.setattr(confidence, "JEV_WEIGHT", 0.4)
    base = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True)
    hi = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True, jev_p=0.95)
    lo = confidence.compute_confidence(FINDING, reproduced=True, p5_ran=True, jev_p=0.05)
    assert lo.value < base.value
    assert "jev=0.95" in hi.rationale
    strong_base = next((r for r in base.rationale if "strong phases" in r), "")
    strong_hi = next((r for r in hi.rationale if "strong phases" in r), "")
    assert strong_hi and strong_hi != strong_base
    # Pinned band outcome on this fixed finding: a confident "not a bug"
    # pulls a reproduced manual finding out of the high band.
    assert (base.band, lo.band) == ("high", "low")


def test_7_15_prep_records_the_real_bug_answer(stub, repo, tmp_path):
    stub.answers["realBug"] = 0.2
    row = _row(_prep(repo, _out(tmp_path)), "CAND-001")
    assert row["jev"]["realBug"]["weight"] == 0.0
    assert row["confidence"]["rationale"][-1].startswith("jev=unobserved")


# ── decision provenance across the whole phase ────────────────────────────


def test_every_p7_decision_names_a_p7_consumer(stub, repo, tmp_path):
    stub.answers.update({"accessLevel": "conditional", "triage_*": 0.9,
                         "duration": "permanent"})
    out = _out(tmp_path)
    prep, cal, tri = _triage(repo, out, [F_THEFT, F_BLANK])
    for art in (prep, cal, tri):
        _assert_ids_resolve(art, tmp_path / "audit")
    for rec in _decisions(tmp_path / "audit").values():
        assert rec["phase"] == "p7"
        assert rec["consumer"].startswith(("p7_severity_triage/", "p8_reporting/"))
