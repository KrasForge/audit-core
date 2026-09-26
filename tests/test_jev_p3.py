"""Phase 3 Jev consumers (#3715): the no-key path is unchanged, and a stubbed
model fills its fields beside the heuristic, with decision ids on the record."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from audit_core import jev
from audit_core.jev import StubTransport
from audit_core.phases.p3_automated_triage import jev_triage as jt
from audit_core.phases.p3_automated_triage.triage_workflow import run_triage_workflow

VAULT = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    mapping(address => uint256) public balances;
    address public owner;

    function withdraw(uint256 amt) external {
        require(balances[msg.sender] >= amt);
        (bool ok, ) = msg.sender.call{value: amt}("");
        require(ok);
        balances[msg.sender] -= amt;
    }

    function pay(address token, address to, uint256 amt) external {
        IERC20(token).transfer(to, amt);
    }

    function fee() external view returns (uint256) {
        return 1;
    }
}
"""


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "target"
    (repo / "src").mkdir(parents=True)
    (repo / "test").mkdir()
    (repo / "src" / "Vault.sol").write_text(VAULT)
    (repo / "test" / "Core.sol").write_text(VAULT)
    return repo


def _sa(findings_by_tool: dict[str, list[dict]]) -> dict:
    return {"runs": [{"tool": t, "status": "ok", "findings": fs}
                     for t, fs in findings_by_tool.items()]}


def _tm() -> dict:
    return {"riskClusters": [{"name": "reentrancy", "description": ""}], "reviewQueue": []}


def _run(tmp_path, sa, *, scope=None):
    repo = _repo(tmp_path)
    out = tmp_path / "target-audit-output" / "p3_automated_triage"
    out.mkdir(parents=True)
    t = run_triage_workflow(sa, _tm(), {}, {}, output_dir=out, scope=scope, repo=repo)
    return t, out.parent


#: Neutral answers: agree with every heuristic, and leave every Choice below
#: its confidence threshold, so a test moves only the answer it names.
_DEFAULTS = {"truePositive": 0.9, "styleOrGas": 0.0, "benign": 0.9, "sameDefect": 0.0}


def _low_choice(q):
    labels = list(q["criteria"])
    return {"type": "choice", "choice": labels[0], "confidence": 0.1,
            "probabilities": {lb: 1 / len(labels) for lb in labels}}


def _answers(**by_suffix):
    """Stub answer fn: question-name suffix → value."""
    def fn(name, q, state):
        qn = name.rsplit(".", 1)[-1]
        if qn in by_suffix:
            return by_suffix[qn]
        if qn in _DEFAULTS:
            return _DEFAULTS[qn]
        if q.get("type") == "choice":
            return _low_choice(q)
        return None
    return fn


REENT = {"detector": "reentrancy-eth", "severity": "High", "file": "src/Vault.sol",
         "line": 10, "description": "Reentrancy in Vault.withdraw"}


# ── no key: byte-identical ────────────────────────────────────────────────


def test_no_key_triage_has_no_jev_fields(tmp_path):
    sa = _sa({"slither": [dict(REENT)]})
    t, root = _run(tmp_path, sa)
    d = t.to_dict()
    blob = json.dumps(d)
    for k in ("jevProbability", "jevDecisionId", "jevSignals", "heuristicValue"):
        assert k not in blob
    assert d["confirmedLeads"][0]["llmReasoning"] == ""
    assert not (root / jev.DECISIONS_FILE).exists()


def test_no_key_to_dict_matches_plain_asdict_shape(tmp_path):
    from dataclasses import asdict

    from audit_core.models import JEV_ROW_FIELDS
    sa = _sa({"slither": [dict(REENT)]})
    t, _ = _run(tmp_path, sa)
    raw = asdict(t)
    for row in raw["confirmedLeads"]:
        for k in JEV_ROW_FIELDS:
            row.pop(k)
    assert t.to_dict() == raw


# ── 3.8 / 3.19: true-positive Noul ────────────────────────────────────────


def test_tp_answer_stamped_and_heuristic_kept(tmp_path):
    stub = StubTransport(_answers(truePositive=0.9, styleOrGas=0.1))
    with jev.override_transport(stub):
        t, root = _run(tmp_path, _sa({"slither": [dict(REENT)]}))
    lead = t.confirmedLeads[0]
    assert lead.jevProbability == pytest.approx(0.9)
    assert jev.is_decision_id(lead.jevDecisionId)
    assert lead.heuristicValue["bucket"] == "confirmed"
    assert lead.llmReasoning.startswith(f"jev {lead.jevDecisionId} p=0.9000")
    assert lead.matchesRiskCluster == "reentrancy"
    ids = {r["id"] for r in jev.load_decisions(root)}
    assert lead.jevDecisionId in ids
    assert not [i for i in jev.validation_issues(root, env={}) if i[0] == "error"]
    # one request for the file carries every question
    assert len(stub.calls) == 1


def test_low_tp_withholds_promotion_but_never_promotes(tmp_path):
    low = dict(REENT, detector="reentrancy-no-eth", line=12)
    with jev.override_transport(StubTransport(_answers(truePositive=0.1))):
        t, _ = _run(tmp_path, _sa({"slither": [low]}))
    assert not t.confirmedLeads
    s = t.suspicious[0]
    assert s.heuristicValue["bucket"] == "confirmed"
    assert s.jevProbability == pytest.approx(0.1)


def test_high_tp_does_not_promote_without_heuristic_signal(tmp_path):
    f = {"detector": "weird-thing", "severity": "Medium", "file": "src/Vault.sol",
         "line": 16, "description": "something"}
    with jev.override_transport(StubTransport(_answers(truePositive=0.99))):
        t, _ = _run(tmp_path, _sa({"aderyn": [f]}))
    assert not t.confirmedLeads and t.suspicious


# ── 3.9: suspicious confidence ────────────────────────────────────────────


def test_suspicious_confidence_blends_tp(tmp_path):
    f = {"detector": "weird-thing", "severity": "Medium", "file": "src/Vault.sol",
         "line": 16, "description": "something"}
    t0, _ = _run(tmp_path / "a", _sa({"aderyn": [dict(f)]}))
    base = t0.suspicious[0].confidence
    with jev.override_transport(StubTransport(_answers(truePositive=1.0, styleOrGas=0.0))):
        t, _ = _run(tmp_path / "b", _sa({"aderyn": [dict(f)]}))
    s = t.suspicious[0]
    assert s.heuristicValue["confidence"] == base
    assert s.confidence == pytest.approx(jt.SUSPICIOUS_TP_WEIGHT + (1 - jt.SUSPICIOUS_TP_WEIGHT) * base)


# ── 3.6: known benign pattern ─────────────────────────────────────────────


def test_test_dir_source_not_blanket_dismissed_when_model_says_not_benign(tmp_path):
    f = dict(REENT, file="test/Core.sol")
    t0, _ = _run(tmp_path / "a", _sa({"slither": [dict(f)]}))
    assert t0.dismissed and not t0.confirmedLeads  # #3514 today
    with jev.override_transport(StubTransport(_answers(benign=0.05, truePositive=0.9))):
        t, _ = _run(tmp_path / "b", _sa({"slither": [dict(f)]}))
    assert not t.dismissed
    row = (t.confirmedLeads or t.suspicious)[0]
    assert row.heuristicValue["bucket"] == "dismissed"
    assert "benign" in row.jevSignals


def test_unchecked_transfer_not_dismissed_by_blanket_unused_return(tmp_path):
    f = {"detector": "unused-return", "severity": "Low", "file": "src/Vault.sol",
         "line": 16, "description": "Vault.pay ignores return value by IERC20(token).transfer(to,amt)"}
    with jev.override_transport(StubTransport(_answers(benign=0.1))):
        t, _ = _run(tmp_path, _sa({"slither": [f]}))
    # The #3902 guard (fp_classification's `_unused_return_is_safe`) already
    # keeps an unchecked `transfer` out of the dismissal candidates, so the
    # benign Noul is never consulted for it: the row stays undismissed either way.
    assert not t.dismissed


def test_benign_answer_keeps_the_dismissal(tmp_path):
    f = dict(REENT, file="test/Core.sol")
    with jev.override_transport(StubTransport(_answers(benign=0.95))):
        t, _ = _run(tmp_path, _sa({"slither": [f]}))
    assert t.dismissed and t.dismissed[0].jevSignals["benign"]["jevProbability"] == pytest.approx(0.95)


# ── 3.7: style / gas ──────────────────────────────────────────────────────


def test_style_gas_noul_replaces_name_list(tmp_path):
    f = {"detector": "brand-new-lint", "severity": "Low", "file": "src/Vault.sol",
         "line": 19, "description": "use named return"}
    t0, _ = _run(tmp_path / "a", _sa({"solhint": [dict(f)]}))
    assert t0.suspicious  # the name is not on the list
    with jev.override_transport(StubTransport(_answers(styleOrGas=0.95))):
        t, _ = _run(tmp_path / "b", _sa({"solhint": [dict(f)]}))
    assert t.dismissed and not t.suspicious
    assert t.dismissed[0].heuristicValue["bucket"] == "suspicious"


# ── 3.1 / 3.4: severity and category Choices ──────────────────────────────


def test_severity_choice_overrides_only_when_confident(tmp_path):
    f = {"detector": "odd-rule", "severity": "Medium", "file": "src/Vault.sol",
         "line": 16, "description": "unknown label defaulted to medium"}
    with jev.override_transport(StubTransport(_answers(severity="low"))):
        t, _ = _run(tmp_path, _sa({"semgrep": [f]}))
    row = t.suspicious[0]
    assert row.severity == "Low"
    assert row.heuristicValue["severity"] == "Medium"
    assert row.jevSignals["severity"]["label"] == "low"


def test_low_confidence_severity_keeps_lookup(tmp_path):
    f = {"detector": "odd-rule", "severity": "Medium", "file": "src/Vault.sol",
         "line": 16, "description": "x"}

    def fn(name, q, state):
        if name.endswith(".severity"):
            labels = list(q["criteria"])
            return {"type": "choice", "choice": "low", "confidence": 0.3,
                    "probabilities": {lb: 0.2 for lb in labels}}
        return None
    with jev.override_transport(StubTransport(fn)):
        t, _ = _run(tmp_path, _sa({"semgrep": [f]}))
    row = t.suspicious[0]
    assert row.severity == "Medium"
    assert row.jevSignals["severity"]["label"] == "unknown"


def test_category_choice_lands_in_category(tmp_path):
    f = {"detector": "odd-rule", "severity": "Medium", "file": "src/Vault.sol",
         "line": 10, "description": "state written after external call"}
    with jev.override_transport(StubTransport(_answers(category="DASP-1: Reentrancy"))):
        t, _ = _run(tmp_path, _sa({"semgrep": [f]}))
    row = (t.confirmedLeads or t.suspicious)[0]
    assert row.category == "DASP-1: Reentrancy"
    assert row.heuristicValue["category"] == "DASP-10: Unknown"


# ── 3.5: same defect ──────────────────────────────────────────────────────


def test_bucket_edge_pair_merges_on_same_defect(tmp_path):
    a = dict(REENT, line=49)
    b = dict(REENT, detector="reentrancy", line=51)
    t0, _ = _run(tmp_path / "a", _sa({"slither": [dict(a)], "aderyn": [dict(b)]}))
    assert len(t0.confirmedLeads) == 2  # split on the 50-line bucket edge (#1051)
    assert not any(c.correlationGroup for c in t0.confirmedLeads)
    with jev.override_transport(StubTransport(_answers(sameDefect=0.9, truePositive=0.9))):
        t, _ = _run(tmp_path / "b", _sa({"slither": [dict(a)], "aderyn": [dict(b)]}))
    assert len(t.confirmedLeads) == 1
    lead = t.confirmedLeads[0]
    assert lead.correlationGroup
    same = lead.jevSignals["sameDefect"]
    assert same and same[0]["merged"] is True and same[0]["heuristicValue"] is False


def test_model_can_split_what_the_heuristic_merged(tmp_path):
    a = dict(REENT)
    b = dict(REENT, detector="reentrancy-no-eth")
    with jev.override_transport(StubTransport(_answers(sameDefect=0.1, truePositive=0.9))):
        t, _ = _run(tmp_path, _sa({"slither": [a], "aderyn": [b]}))
    assert len(t.confirmedLeads) + len(t.suspicious) == 2


# ── bugbench reaches the probability ──────────────────────────────────────


def test_bugbench_collect_findings_reads_the_triage_probability(tmp_path):
    from audit_core.bugbench import collect_findings, finding_probability

    sa = _sa({"slither": [dict(REENT)]})
    with jev.override_transport(StubTransport(_answers(truePositive=0.8))):
        t, root = _run(tmp_path, sa)
    p3 = root / "p3_automated_triage"
    (p3 / "static-analysis.json").write_text(json.dumps(sa))
    (p3 / "triage.json").write_text(json.dumps(t.to_dict()))
    rows = collect_findings(root)
    assert [finding_probability(r, "jevProbability") for r in rows] == [pytest.approx(0.8)]


def test_bugbench_without_model_rows_unchanged(tmp_path):
    from audit_core.bugbench import collect_findings

    sa = _sa({"slither": [dict(REENT)]})
    t, root = _run(tmp_path, sa)
    p3 = root / "p3_automated_triage"
    (p3 / "static-analysis.json").write_text(json.dumps(sa))
    (p3 / "triage.json").write_text(json.dumps(t.to_dict()))
    assert "jevProbability" not in collect_findings(root)[0]
