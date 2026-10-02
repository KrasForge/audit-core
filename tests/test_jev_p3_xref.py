"""Rows 3.10 (#3793) and 3.11 (#3799): threat pairings and the combined confidence.

The cross-referencing step asks, per file, whether each finding threatens each
candidate threat-model item, fills or clears the matcher fields on a confident
answer, and replaces the ``max(upstream, xref)`` confidence with the
true-positive and pairing probabilities combined. Promotion still needs the
true-positive answer (row 3.8) not to say no.
"""

from __future__ import annotations

import copy

from audit_core import jev
from tests import test_jev_p3 as base

_reset = base._reset
keyless = base.keyless
stub = base.stub
repo = base.repo
out = base.out


def _tp(p: float) -> dict:
    return {"truePositive": {"decisionId": "JEV-00000000000000b1", "primitive": "noul",
                             "answer": p, "probability": p}}


def _row(**kw) -> dict:
    row = {"detector": "reentrancy-no-eth", "file": "src/Vault.sol", "line": 14,
           "severity": "High", "reason": "high/medium finding", "confidence": 0.6,
           "category": "DASP-1: Reentrancy", "correlationGroup": "", "llmReasoning": "",
           "tool": "slither"}
    row.update(kw)
    return row


def _xref(triage, threat, *, repo=None, out=None):
    from audit_core.phases.p3_automated_triage.cross_referencing import run_cross_referencing

    return run_cross_referencing(copy.deepcopy(triage), threat, {}, {}, repo=repo,
                                 output_dir=out, skip_tools=True).to_dict()


ORACLE = {"riskClusters": [{"name": "oracle", "description": "price feed manipulation"}]}


def test_xref_keyless_is_unchanged(keyless, repo, out):
    triage = {"suspicious": [_row(jev=_tp(0.9))], "confirmedLeads": [], "dismissed": []}
    assert _xref(triage, ORACLE, repo=repo, out=out) == _xref(triage, ORACLE)


def test_a_yes_fills_the_matcher_field_and_promotes(stub, repo, out):
    from audit_core.phases.p3_automated_triage import jev_p3

    stub.answers = {"threat": 0.9}
    t = _xref({"suspicious": [_row(jev=_tp(0.8))]}, ORACLE, repo=repo, out=out)
    lead = t["confirmedLeads"][0]
    assert lead["matchesRiskCluster"] == "oracle"
    rec = lead["jev"]["threat"]["risk_cluster"]
    assert rec["heuristicValue"] == "" and rec["applied"] is True and rec["item"] == "rc0"
    assert lead["confidence"] == round(jev_p3.XREF_TP_WEIGHT * 0.8
                                       + (1 - jev_p3.XREF_TP_WEIGHT) * 0.9, 4)
    assert lead["jev"]["xrefConfidence"]["heuristicValue"] == 0.6
    assert lead["jev"]["xrefConfidence"]["truePositiveDecision"] == "JEV-00000000000000b1"


def test_a_no_clears_the_token_match(stub, repo, out):
    stub.answers = {"threat": 0.1}
    threat = {"riskClusters": [{"name": "reentrancy", "description": "reentrant withdraw"}]}
    t = _xref({"suspicious": [_row(jev=_tp(0.8))]}, threat, repo=repo, out=out)
    assert not t["confirmedLeads"]
    rec = t["suspicious"][0]["jev"]["threat"]["risk_cluster"]
    assert rec["heuristicValue"] == "reentrancy" and rec["applied"] is True


def test_a_true_positive_no_holds_the_promotion_back(stub, repo, out):
    stub.answers = {"threat": 0.9}
    t = _xref({"suspicious": [_row(jev=_tp(0.1))]}, ORACLE, repo=repo, out=out)
    assert not t["confirmedLeads"]
    assert t["suspicious"][0]["jev"]["heldBack"] == "confirmed"


def test_large_threat_models_ask_only_the_matchers_pick(stub, repo, out):
    clusters = [{"name": f"c{i}", "description": "unrelated words here"} for i in range(9)]
    clusters.append({"name": "reentrancy", "description": "x"})
    stub.answers = {"threat": 0.5}
    _xref({"suspicious": [_row(jev=_tp(0.8))]}, {"riskClusters": clusters}, repo=repo, out=out)
    asked = [n for _s, qs, _m in stub.calls for n in qs]
    assert asked == ["threat_r0_rc9"]


def test_style_record_decides_the_style_gate(stub, repo, out):
    stub.answers = {"threat": 0.9}
    style_yes = {**_tp(0.8), "styleGas": {"decisionId": "JEV-00000000000000b2",
                                          "primitive": "noul", "answer": 0.95,
                                          "probability": 0.95}}
    t = _xref({"suspicious": [_row(detector="odd", jev=style_yes)]}, ORACLE, repo=repo, out=out)
    assert not t["confirmedLeads"]
    # the name says style, the answer says not: the answer decides
    style_no = {**_tp(0.8), "styleGas": {**style_yes["styleGas"], "answer": 0.05,
                                         "probability": 0.05}}
    base._fresh(stub, out)
    t = _xref({"suspicious": [_row(detector="gas-thing", jev=style_no)]}, ORACLE,
              repo=repo, out=out)
    assert t["confirmedLeads"]


def test_jev_and_llm_reasoning_survive_the_rebuild(stub, repo, out):
    stub.answers = {"threat": 0.5}
    row = _row(jev=_tp(0.8), llmReasoning="jev:JEV-00000000000000b1 truePositive p=0.8 model=m")
    t = _xref({"suspicious": [row], "dismissed": [{"detector": "d", "jev": _tp(0.2),
                                                   "llmReasoning": "x"}]},
              {}, repo=repo, out=out)
    assert t["suspicious"][0]["jev"]["truePositive"]["probability"] == 0.8
    assert t["suspicious"][0]["llmReasoning"].startswith("jev:")
    assert t["dismissed"][0]["jev"]["truePositive"]["probability"] == 0.2
    assert jev.enabled()
