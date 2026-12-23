"""Rows 3.14 (#3822) and 3.15 (#3826): the true-positive answer, read downstream.

Neither row asks anything. 3.14 turns the recorded row 3.8 answer into a
per-finding ``tp_rejected`` fact the correlation ruleset joins with the
file-level condition; 3.15 orders the review-queue additions by it.
"""

from __future__ import annotations

from audit_core.models import ConfirmedLead, ExtraReviewTarget, SuspiciousItem, Triage
from tests import test_jev_p3 as base

_reset = base._reset
keyless = base.keyless
stub = base.stub


def _rec(p: float, did: str = "JEV-00000000000000c1") -> dict:
    return {"truePositive": {"decisionId": did, "primitive": "noul", "answer": p,
                             "probability": p}}


SA = {"runs": [{"tool": "slither", "findings": [
    {"detector": "a", "file": "src/Vault.sol", "line": 10},
    {"detector": "b", "file": "src/Vault.sol", "line": 20},
]}]}
THREAT = {"reviewQueue": [{"entryPoint": "Vault.withdraw"}]}
TRIAGE = {"suspicious": [
    {"detector": "a", "file": "src/Vault.sol", "line": 10, "jev": _rec(0.9)},
    {"detector": "b", "file": "src/Vault.sol", "line": 20, "jev": _rec(0.1, "JEV-00000000000000c2")},
]}


def _decisions(res) -> dict[str, str]:
    d = res.to_dict()
    return {e["detector"]: (bucket, e) for bucket in ("promoted", "needsReview", "blocked")
            for e in d[bucket]}


def test_correlation_keyless_is_unchanged(keyless):
    from audit_core.phases.p3_automated_triage.correlation_rules import run_correlation

    assert run_correlation(SA, THREAT, triage=TRIAGE).to_dict() == \
        run_correlation(SA, THREAT).to_dict()


def test_two_findings_in_one_lane_file_get_different_verdicts(stub):
    from audit_core.phases.p3_automated_triage.correlation_rules import run_correlation

    base_verdicts = _decisions(run_correlation(SA, THREAT))
    assert base_verdicts["a"][0] == base_verdicts["b"][0] == "promoted"   # file-level only
    got = _decisions(run_correlation(SA, THREAT, triage=TRIAGE))
    assert got["a"][0] == "promoted" and got["b"][0] == "needsReview"
    rec = got["b"][1]["jev"]["truePositive"]
    assert rec["heuristicValue"] == "promote" and rec["state"] == "no"
    assert got["a"][1]["jev"]["truePositive"]["heuristicValue"] == "promote"
    assert not stub.calls


def test_blocked_row_keeps_its_provenance():
    from audit_core.phases.p3_automated_triage.triage_output import apply_correlation

    row = {"detector": "reentrancy-benign", "file": "f", "line": 1,
           "llmReasoning": "jev:JEV-00000000000000c1 truePositive p=0.9 model=m",
           "jev": _rec(0.9)}
    corr = {"blocked": [{"detector": "reentrancy-benign", "file": "f", "line": 1,
                         "decision": "blocked", "why": []}]}
    out = apply_correlation({"suspicious": [row]}, corr)
    assert out["dismissed"][0]["jev"] == row["jev"]
    plain = apply_correlation({"suspicious": [{**row, "llmReasoning": "", "jev": {}}]}, corr)
    assert "jev" not in plain["dismissed"][0] and "llmReasoning" not in plain["dismissed"][0]


def _triage() -> Triage:
    return Triage(
        confirmedLeads=[
            ConfirmedLead(detector="x", file="src/Weak.sol", line=1, reason="r",
                          jev=_rec(0.2)),
            ConfirmedLead(detector="y", file="src/Strong.sol", line=2, reason="r",
                          jev=_rec(0.95, "JEV-00000000000000c3")),
        ],
        suspicious=[SuspiciousItem(detector="z", file="src/Extra.sol", line=3,
                                   jev=_rec(0.6, "JEV-00000000000000c4"))],
        extraReviewTargets=[ExtraReviewTarget(file="src/Extra.sol", reason="e"),
                            ExtraReviewTarget(file="src/None.sol", reason="e")],
    )


def test_review_queue_additions_keyless_is_unchanged(keyless):
    from audit_core.phases.p3_automated_triage.triage_output import build_review_queue_additions

    adds = build_review_queue_additions(_triage())
    assert [a["priority"] for a in adds] == [1, 1, 2, 2]
    assert all("jev" not in a for a in adds)


def test_review_queue_additions_ordered_by_probability(stub):
    from audit_core.phases.p3_automated_triage.triage_output import build_review_queue_additions

    adds = build_review_queue_additions(_triage())
    assert [a["entryPoint"].split(":")[0] for a in adds] == \
        ["src/Strong.sol", "src/Extra.sol", "src/Weak.sol", "src/None.sol"]
    assert adds[0]["priority"] == 1.05
    assert adds[0]["jev"]["priority"]["heuristicValue"] == 1
    assert adds[1]["jev"]["priority"]["heuristicValue"] == 2
    assert adds[-1]["priority"] == 2 and "jev" not in adds[-1]
    assert not stub.calls
