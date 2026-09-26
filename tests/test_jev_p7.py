"""Phase 7 Jev consumers: 7.1-7.15 (#3719). The no-key path is unchanged; with a
stub the answer fills its field beside the heuristic value and a decision id."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import confidence, jev
from audit_core.jev import StubTransport
from audit_core.phases.p7_severity_triage import jev_signals as js7
from audit_core.phases.p7_severity_triage.automated_severity_prep import (
    run_automated_severity_prep,
)

SOL = "contract V {\n  uint x;\n  function f(uint a) external {\n    x = a;\n  }\n}\n"


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    r = tmp_path / "repo"
    r.mkdir()
    (r / "V.sol").write_text(SOL)
    return r


@pytest.fixture
def out(tmp_path: Path) -> Path:
    p = tmp_path / "out" / "p7_severity_triage"
    p.mkdir(parents=True)
    return p


def _vf():
    return {"findings": [
        {"id": "F-1", "title": "x overwrite", "classification": "weird-class",
         "file": "V.sol", "line": 4, "rootCause": "f sets x", "impact": "loss",
         "description": "anyone can call f, permissionless"},
        {"id": "F-2", "title": "other", "classification": "theft", "file": "V.sol",
         "function": "f", "rootCause": "f sets x again", "impact": "drain"},
    ]}


TM = {"environmentAssumptions": [
    {"assumption": "oracle price is fresh", "breakageConsequence": "drain"}]}


def _prep(repo, out, vf=None, tm=None, scope=None):
    return run_automated_severity_prep(
        repo, vf or _vf(), {}, scope or {}, tm if tm is not None else TM,
        output_dir=out).to_dict()


def _stub(overrides=None, noul=0.95):
    overrides = overrides or {}

    def fn(name, q, state):
        for key, val in overrides.items():
            if name == key or (key.endswith("*") and name.startswith(key[:-1])):
                return val
        return noul if q["type"] == "noul" else None

    return StubTransport(fn)


def _ids_resolve(root: Path, data) -> None:
    known = {r["id"] for r in jev.load_decisions(root)}
    for did in set(__import__("re").findall(jev.DECISION_ID_RE_SRC, json.dumps(data))):
        assert did in known


# ── no key: byte-identical ──────────────────────────────────────────────────


def test_no_key_prep_has_no_jev_fields_and_asks_nothing(repo, out, monkeypatch):
    called = []
    monkeypatch.setattr(js7, "finding_state", lambda *a, **k: called.append(1) or {})
    data = _prep(repo, out)
    blob = json.dumps(data)
    assert '"jev"' not in blob and "JEV-" not in blob
    assert not called
    assert not (out.parent / jev.DECISIONS_FILE).exists()


def test_models_drop_unset_jev_fields():
    from audit_core.models import SeverityPrep, SeverityPrepFinding

    d = SeverityPrep(findings=[SeverityPrepFinding(findingId="a")]).to_dict()
    assert "jev" not in d["findings"][0]
    d2 = SeverityPrep(findings=[SeverityPrepFinding(findingId="a", jev={"x": 1})]).to_dict()
    assert d2["findings"][0]["jev"] == {"x": 1}


# ── 7A with a stub ──────────────────────────────────────────────────────────


def test_7a_one_request_per_finding_with_body(repo, out):
    stub = _stub()
    with jev.override_transport(stub):
        _prep(repo, out)
    assert len(stub.calls) == 2
    # `ask_many` sends from a thread pool, so the calls arrive in any order.
    by_id = {c["state"]["finding"]["id"]: c for c in stub.calls}
    st = by_id["F-1"]["state"]
    assert "x = a" in st["code"]["function"]
    qs = by_id["F-1"]["questions"]
    for name in ("accessLevel", "scope", "permanent", "directTheft", "protocolWide",
                 "violatesAssumptions", "impactQuantified", "rootCauseNamesPath",
                 "cantinaImpact", "cantinaLikelihood", "fundLoss", "realBug",
                 "impactCategory", "threat.assumption:0", "threatFloor.assumption:0"):
        assert name in qs, name
    # 7.1: a mapped classification never consults the Choice (#3724)
    (other,) = [c for fid, c in by_id.items() if fid != "F-1"]
    assert "impactCategory" not in other["questions"]


def test_7_1_fills_unmapped_category_keeps_heuristic(repo, out):
    with jev.override_transport(_stub({"impactCategory": "insolvency"})):
        data = _prep(repo, out)
    f1 = data["findings"][0]
    assert f1["impactCategory"] == "Insolvency / bad debt"
    rec = f1["jev"]["impactCategory"]
    assert rec["heuristicValue"] == "" and rec["applied"] and jev.is_decision_id(rec["jevDecisionId"])
    _ids_resolve(out.parent, data)


def test_7_1_low_confidence_leaves_blank(repo, out):
    low = {"type": "choice", "choice": "theft", "confidence": 0.3,
           "probabilities": {"theft": 0.3}}
    with jev.override_transport(_stub({"impactCategory": low})):
        f1 = _prep(repo, out)["findings"][0]
    assert f1["impactCategory"] == ""
    assert f1["jev"]["impactCategory"]["answer"] == "unknown"
    assert not f1["jev"]["impactCategory"]["applied"]


def test_7_2_access_level_overrides_keyword_and_keeps_it(repo, out):
    with jev.override_transport(_stub({"accessLevel": "privileged"})):
        f1 = _prep(repo, out)["findings"][0]
    assert f1["accessLevel"] == "privileged"
    assert f1["jev"]["accessLevel"]["heuristicValue"] == "permissionless"


def test_7_2_never_permissionless_below_threshold(repo, out):
    low = {"type": "choice", "choice": "permissionless", "confidence": 0.5,
           "probabilities": {"permissionless": 0.5}}
    vf = _vf()
    vf["findings"][0]["description"] = "a keeper path"
    with jev.override_transport(_stub({"accessLevel": low})):
        f1 = _prep(repo, out, vf)["findings"][0]
    assert f1["accessLevel"] == "unknown"  # the keyword value stands
    assert f1["jev"]["accessLevel"]["answer"] == "unknown"


def test_7_3_scope(repo, out):
    with jev.override_transport(_stub({"scope": "single-user"})):
        f2 = _prep(repo, out)["findings"][1]
    assert f2["scope"] == "single-user"
    assert f2["jev"]["scope"]["heuristicValue"] == "protocol-wide"


def test_7_4_triage_nouls_and_realistic_untouched(repo, out):
    base = _prep(repo, out)["findings"][1]["triagePreFill"]
    with jev.override_transport(_stub({"directTheft": 0.05, "permanent": 0.5})):
        f2 = _prep(repo, out)["findings"][1]
    assert f2["triagePreFill"]["directTheft"] is False
    assert f2["jev"]["triagePreFill.directTheft"]["heuristicValue"] is True
    # between 1-τ and τ the heuristic stands
    assert f2["triagePreFill"]["permanent"] == base["permanent"]
    assert not f2["jev"]["triagePreFill.permanent"]["applied"]
    assert f2["triagePreFill"]["realistic"] == base["realistic"]


def test_7_5_threat_join_below_threshold_is_no_join(repo, out):
    vf = _vf()
    vf["findings"][0]["rootCause"] = "oracle price freshness is not checked"
    base = _prep(repo, out, vf)["findings"][0]
    assert base["impactFloor"] == "High"  # the token join fires on 'oracle'
    with jev.override_transport(_stub({"threat.*": 0.2})):
        f1 = _prep(repo, out, vf)["findings"][0]
    assert f1["impactFloor"] == ""
    rec = f1["jev"]["threatSignals"]
    assert rec["answer"] == [] and rec["heuristicValue"]


def test_7_5_threat_join_floor_from_score(repo, out):
    with jev.override_transport(_stub({"threat.*": 0.9, "threatFloor.*": 3})):
        f1 = _prep(repo, out)["findings"][0]
    assert f1["impactFloor"] == "Critical"
    assert f1["jev"]["threatSignals"]["violatesAssumption"] is True


def test_7_6_chainable_from_capability_noul(repo, out):
    with jev.override_transport(_stub({"enables.*": 0.1})):
        data = _prep(repo, out)
    f1 = data["findings"][0]
    assert f1["triagePreFill"]["chainable"] is False
    assert f1["jev"]["triagePreFill.chainable"]["heuristicValue"] == ["F-2"]


def test_7_7_confidence_signals(repo, out):
    with jev.override_transport(_stub({"rootCauseNamesPath": 0.05})):
        f1 = _prep(repo, out)["findings"][0]
    assert f1["confidenceScore"]["rootCauseVerified"] is False
    assert f1["jev"]["confidenceScore.rootCauseNamesPath"]["heuristicValue"] is True


def test_7_8_cantina_axes(repo, out):
    scope = {"engagement": {"platform": "cantina"}}
    with jev.override_transport(_stub({"cantinaImpact": 2, "cantinaLikelihood": 2})):
        f1 = _prep(repo, out, scope=scope)["findings"][0]
    assert "Impact high × Likelihood high" in f1["platformRubric"]["rubricNotes"]
    assert f1["jev"]["platformRubric.impactAxis"]["applied"]


def test_7_9_duplicate_choice_none(repo, out):
    with jev.override_transport(_stub({"duplicateOf": js7.DUPLICATE_NONE})):
        f1 = _prep(repo, out)["findings"][0]
    assert f1["duplicateLikelihood"]["closestMatch"] == ""
    assert f1["jev"]["duplicateLikelihood"]["answer"] == "none"
    assert "heuristicValue" in f1["jev"]["duplicateLikelihood"]


def test_7_15_answered_but_weight_zero_is_unobserved(repo, out):
    base = _prep(repo, out)["findings"][0]["confidence"]
    with jev.override_transport(_stub()):
        c = _prep(repo, out)["findings"][0]["confidence"]
    assert c["value"] == base["value"] and c["band"] == base["band"]


# ── 7.15 compute_confidence ─────────────────────────────────────────────────

FINDINGS_715 = [
    {"id": "a", "source": "manual", "poc": {"file": "t.sol"}},
    {"id": "b", "source": "static"},
    {"id": "c", "source": "manual", "economics": {"profitable": True, "determined": True}},
]


def test_7_15_absent_is_byte_identical():
    for f in FINDINGS_715:
        assert confidence.compute_confidence(f) == confidence.compute_confidence(f, jev_p=None)


def test_7_15_observed_term_joins_mean_strong_count_and_rationale(monkeypatch):
    monkeypatch.setattr(confidence, "JEV_WEIGHT", 0.3)
    f = FINDINGS_715[0]
    base = confidence.compute_confidence(f)
    hi = confidence.compute_confidence(f, jev_p=0.95)
    lo = confidence.compute_confidence(f, jev_p=0.05)
    assert hi.value > base.value > lo.value
    assert any(r.startswith("jev=0.95") for r in hi.rationale)
    assert "strong" in " ".join(hi.rationale)


def test_7_15_band_pin_at_shipped_weight():
    # JEV_WEIGHT ships at 0: the answer is recorded, the band does not move.
    assert confidence.JEV_WEIGHT == 0.0
    bands = [confidence.compute_confidence(f, jev_p=0.01).band for f in FINDINGS_715]
    assert bands == [confidence.compute_confidence(f).band for f in FINDINGS_715]


# ── 7B (7.6, 7.10, 7.11) ────────────────────────────────────────────────────

from audit_core.phases.p7_severity_triage.semi_automated_calibration import (  # noqa: E402
    _is_refuted,
    run_semi_automated_calibration,
)


def _calib(repo, out, prep, vf=None):
    return run_semi_automated_calibration(
        repo, prep, vf or _vf(), TM, {}, output_dir=out).to_dict()


def test_7b_no_key_has_no_jev_fields(repo, out):
    data = _calib(repo, out, _prep(repo, out))
    assert '"jev"' not in json.dumps(data)


def test_7_10_refuted_noul_is_a_fallback_only():
    assert _is_refuted({"title": "REFUTED path"}) is True
    assert _is_refuted({"title": "REFUTED path"}, argued_not_a_bug=False) is False
    assert _is_refuted({"status": "invalid", "title": "x"}, argued_not_a_bug=False) is True


def test_7_10_realism_and_design(repo, out):
    vf = _vf()
    vf["findings"][0]["preconditions"] = ["the oracle is down", "whenever users deposit"]
    vf["findings"][0]["description"] = "working as intended"
    prep = _prep(repo, out, vf)
    base = _calib(repo, out, prep, vf)["findings"][0]
    assert base["designVsImpl"]["isDesignIssue"] is True
    stub = _stub({"realism.0": "realistic", "realism.1": "unrealistic",
                  "designDecision": 0.9, "explicitlyNotDesign": 0.1,
                  "designIsVulnerability": 0.9})
    with jev.override_transport(stub):
        f1 = _calib(repo, out, prep, vf)["findings"][0]
    assert f1["conditionAnnotation"]["conditionRealism"] == "edge-case"
    assert f1["jev"]["conditionAnnotation.conditionRealism"]["heuristicValue"] == "likely"
    assert f1["designVsImpl"]["isDesignIssue"] is False
    assert f1["jev"]["designVsImpl.isDesignIssue"]["heuristicValue"] is True
    _ids_resolve(out.parent, f1)


def test_7_11_warning_follows_noul_and_keeps_substring(repo, out):
    vf = _vf()
    vf["findings"][1]["severity"] = "High"
    prep = _prep(repo, out, vf)
    with jev.override_transport(_stub({"roundingSubDust": 0.95, "privilegedTrusted": 0.05,
                                       "reentrancyNoExtraction": 0.05, "refuted": 0.05})):
        f2 = _calib(repo, out, prep, vf)["findings"][1]
    assert any("sub-dust" in w for w in f2["calibrationWarnings"])
    assert f2["jev"]["calibrationWarnings.roundingSubDust"]["heuristicValue"] is False


def test_7_6_chain_edges_come_from_the_7a_answer(repo, out):
    with jev.override_transport(_stub({"enables.*": 0.05})):
        prep = _prep(repo, out)
        data = _calib(repo, out, prep)
    f1 = data["findings"][0]
    assert f1["chainDetection"]["isChained"] is False
    assert f1["jev"]["chainDetection"]["answer"] == []


# ── 7C (7.12, 7.13) ─────────────────────────────────────────────────────────

from audit_core.phases.p7_severity_triage.manual_severity_judgment import (  # noqa: E402
    run_manual_severity_judgment,
)

TM_7C = {"environmentAssumptions": [
    {"assumption": "The oracle price is validated against a TWAP"},
    {"assumption": "Keepers are trusted"},
]}


def _vf_7c():
    vf = _vf()
    vf["findings"][0]["preconditions"] = ["the oracle price can be manipulated"]
    vf["findings"][1]["classification"] = "weird-class"  # same impact enum as F-1
    return vf


def _triage(repo, out, vf):
    prep = _prep(repo, out, vf)
    cal = _calib(repo, out, prep, vf)
    return run_manual_severity_judgment(
        repo, prep, cal, vf, TM_7C, {}, output_dir=out).to_dict()


def test_7c_no_key_unchanged(repo, out):
    data = _triage(repo, out, _vf_7c())
    blob = json.dumps(data)
    assert '"jev"' not in blob and "proposedDuplicateOf" not in blob


def test_7_12_duration_record_kind_and_proposed_duplicate(repo, out):
    vf = _vf_7c()
    base = {f["id"]: f for f in _triage(repo, out, vf)["findings"]}
    stub = _stub({"duration": "none", "recordKind": "scaffold-artifact",
                  "duplicateOf": "F-2", "contradicts.*": 0.05})
    with jev.override_transport(stub):
        data = _triage(repo, out, vf)
    f1 = {f["id"]: f for f in data["findings"]}["F-1"]
    assert f1["duration"] == "none"
    # the class rule's value (7A's stubbed Nouls made the pre-fill permanent)
    assert f1["jev"]["duration"]["heuristicValue"] == "permanent"
    # advisory only: recordKind and duplicateOf stay on the deterministic rule
    assert f1["recordKind"] == base["F-1"]["recordKind"]
    assert f1["duplicateOf"] == base["F-1"]["duplicateOf"]
    assert f1["jev"]["recordKind"]["applied"] is False
    assert f1["proposedDuplicateOf"] == "F-2"
    _ids_resolve(out.parent, data)


def test_7_13_contradiction_noul(repo, out):
    vf = _vf_7c()
    stub = _stub({"contradicts.0.1": 0.9, "contradicts.*": 0.05})
    with jev.override_transport(stub):
        data = _triage(repo, out, vf)
    f1 = {f["id"]: f for f in data["findings"]}["F-1"]
    assert "contradicts assumption: the oracle price is validated against a twap" in f1["conditions"]
    rec = f1["jev"]["assumptionContradiction.0"]
    assert rec["heuristicValue"] == "" and rec["answer"].startswith("the oracle")
    assert f1["severity"] == {f["id"]: f for f in _triage(repo, out, vf)["findings"]}["F-1"]["severity"]


# ── 7.14 severity decision tasks ────────────────────────────────────────────

from audit_core.phases.p7_severity_triage.severity_proposals import (  # noqa: E402
    apply_severity_decisions,
    prepare_severity_decision_tasks,
)


def _tasks(repo, out, prep, cal, tf=None):
    return prepare_severity_decision_tasks(prep, cal, triaged_findings=tf, platform="cantina",
                                           output_dir=out, repo=repo)


def test_7_14_no_key_tasks_unchanged(repo, out):
    prep = _prep(repo, out)
    cal = _calib(repo, out, prep)
    data = _tasks(repo, out, prep, cal)
    assert [t["findingId"] for t in data["tasks"]] == ["F-1", "F-2"]
    blob = json.dumps(data)
    assert "proposedSeverity" not in blob and "tierProbabilities" not in blob


def test_7_14_prescore_orders_uncertain_first_and_never_applies(repo, out):
    prep = _prep(repo, out)
    cal = _calib(repo, out, prep)
    unsure = {"type": "choice", "choice": "High", "confidence": 0.4,
              "probabilities": {"High": 0.4, "Medium": 0.35, "Low": 0.25}}

    def fn(name, q, state):
        return unsure if state["finding"]["id"] == "F-2" else "Critical"

    with jev.override_transport(StubTransport(fn)):
        data = _tasks(repo, out, prep, cal)
    t = data["tasks"]
    assert [x["findingId"] for x in t] == ["F-2", "F-1"]
    assert t[0]["proposedSeverity"] == "unknown" and t[1]["proposedSeverity"] == "Critical"
    assert t[1]["tierProbabilities"]["Critical"] == pytest.approx(0.9)
    assert jev.is_decision_id(t[1]["jev"]["proposedSeverity"]["jevDecisionId"])
    triaged = {"findings": [{"id": "F-1", "title": "x overwrite"}]}
    res = apply_severity_decisions(triaged, {"F-1": {"justification": "j"}})
    assert "finalSeverity" not in res["triagedFindings"]["findings"][0]


def _same_locus():
    return [
        {"id": "A", "file": "V.sol", "function": "f", "classification": "theft",
         "rootCause": "missing access check lets anyone overwrite x"},
        {"id": "B", "file": "V.sol", "function": "f", "classification": "theft",
         "rootCause": "unguarded storage write in setter"},
        {"id": "C", "file": "V.sol", "function": "g", "classification": "theft",
         "rootCause": "unguarded storage write in setter"},
    ]


def test_7_9_merge_judge_replaces_overlap_threshold_behind_locus_gate():
    from audit_core.dedup import mechanism_candidate_pairs, merge_findings_by_locus

    fs = _same_locus()
    assert mechanism_candidate_pairs(fs) == [(0, 1)]  # C is at another locus
    assert len(merge_findings_by_locus(fs)) == 3  # overlap below 0.4
    assert len(merge_findings_by_locus(fs, same_mechanism=lambda a, b: None)) == 3
    merged = merge_findings_by_locus(fs, same_mechanism=lambda a, b: True)
    assert len(merged) == 2  # the gate still keeps C apart


def test_7_9_mechanism_judge_no_key_is_none(repo, out):
    assert js7.mechanism_judge(repo, out, _same_locus(), "c") is None


def test_7_9_mechanism_judge_with_stub(repo, out):
    from audit_core.dedup import merge_findings_by_locus

    fs = _same_locus()
    with jev.override_transport(_stub({"same.*": 0.9})) as _:
        judge = js7.mechanism_judge(repo, out, fs, "p8_reporting/report-prep.json#mergeGroups")
    assert judge is not None
    assert len(merge_findings_by_locus(fs, same_mechanism=judge)) == 2
    (rec,) = judge.records()
    assert rec["pair"] == ["A", "B"]
    assert rec["sameMechanism"]["heuristicValue"] is False
    assert rec["sameMechanism"]["answer"] is True


def test_7_14_carries_proposed_duplicate_from_7c(repo, out):
    prep = _prep(repo, out)
    cal = _calib(repo, out, prep)
    tf = {"findings": [{"id": "F-1", "proposedDuplicateOf": "F-2"}]}
    data = _tasks(repo, out, prep, cal, tf)
    assert data["tasks"][0]["proposedDuplicateOf"] == "F-2"
