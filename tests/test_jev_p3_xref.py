"""Jev 3.10 / 3.11 in 3.2.2 cross-referencing (#3793, #3799)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p3_automated_triage import jev_triage as jt
from audit_core.phases.p3_automated_triage.cross_referencing import run_cross_referencing

SRC = """pragma solidity ^0.8.20;
contract Oracle {
    uint256 public price;
    function update(uint256 p) external {
        price = p;
    }
}
"""

TM = {"riskClusters": [{"name": "price manipulation",
                        "description": "spot price oracle manipulation"}]}


def _run(tmp_path: Path, triage: dict):
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Oracle.sol").write_text(SRC)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    return run_cross_referencing(triage, TM, {}, {}, repo=repo, skip_tools=True,
                                 output_dir=out), out.parent


SUSP = {"detector": "oracle-price", "file": "src/Oracle.sol", "line": 5,
        "severity": "Medium", "reason": "price manipulation of spot oracle",
        "confidence": 0.3}


def test_no_key_unchanged(tmp_path):
    t, root = _run(tmp_path, {"suspicious": [dict(SUSP)]})
    assert t.confirmedLeads and t.confirmedLeads[0].matchesRiskCluster == "price manipulation"
    assert "jev" not in json.dumps(t.to_dict()).lower()
    assert not (root / jev.DECISIONS_FILE).exists()


def test_rejected_pairing_does_not_promote(tmp_path):
    with jev.override_transport(StubTransport(lambda n, q, s: 0.1)):
        t, root = _run(tmp_path, {"suspicious": [dict(SUSP)]})
    assert not t.confirmedLeads
    s = t.suspicious[0]
    threat = s.jevSignals["threat"][0]
    assert threat["kind"] == "risk cluster" and jev.is_decision_id(threat["jevDecisionId"])
    assert s.heuristicValue["threat"]["risk cluster"] == "price manipulation"
    assert s.heuristicValue["confidence"] == pytest.approx(0.3)
    assert s.confidence == pytest.approx(0.1)  # the pairing alone, no 3.8 answer
    assert threat["jevDecisionId"] in {r["id"] for r in jev.load_decisions(root)}


def test_accepted_pairing_promotes_and_keeps_heuristic_cluster(tmp_path):
    row = dict(SUSP, jevProbability=0.8, jevDecisionId="JEV-aaaaaaaaaaaa")
    with jev.override_transport(StubTransport(lambda n, q, s: 0.9)):
        t, _ = _run(tmp_path, {"suspicious": [row]})
    lead = t.confirmedLeads[0]
    assert lead.matchesRiskCluster == "price manipulation"
    assert lead.jevProbability == pytest.approx(0.8)
    # 3.11: bench-weighted combination, not max(upstream, xref)
    assert lead.confidence == pytest.approx(jt.XREF_TP_WEIGHT * 0.8 + jt.XREF_PAIR_WEIGHT * 0.9)


def test_low_true_positive_withholds_promotion(tmp_path):
    row = dict(SUSP, jevProbability=0.1, jevDecisionId="JEV-aaaaaaaaaaaa")
    with jev.override_transport(StubTransport(lambda n, q, s: 0.9)):
        t, _ = _run(tmp_path, {"suspicious": [row]})
    assert not t.confirmedLeads and t.suspicious


def test_style_gas_answer_gates_promotion(tmp_path):
    # A detector name off the style/gas list, judged style by the model in 3.2.1.
    row = dict(SUSP, jevSignals={"styleOrGas": {"jevDecisionId": "JEV-cccccccccccc",
                                                "jevProbability": 0.95}})
    t, _ = _run(tmp_path, {"suspicious": [row]})
    assert not t.confirmedLeads and t.suspicious


def test_jev_fields_survive_promotion_and_rebuild(tmp_path):
    row = dict(SUSP, jevProbability=0.8, jevDecisionId="JEV-aaaaaaaaaaaa",
               llmReasoning="jev JEV-aaaaaaaaaaaa p=0.8000 model=jev-latest")
    t, _ = _run(tmp_path, {"suspicious": [row], "dismissed": [
        dict(detector="x", file="a.sol", line=1, dismissalReason="r",
             jevProbability=0.2, jevDecisionId="JEV-bbbbbbbbbbbb")]})
    lead = t.confirmedLeads[0]
    assert lead.jevDecisionId == "JEV-aaaaaaaaaaaa"
    assert lead.llmReasoning.startswith("jev JEV-aaaaaaaaaaaa")
    assert t.dismissed[0].jevProbability == pytest.approx(0.2)
