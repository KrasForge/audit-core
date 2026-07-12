"""Tests for the Phase 8C report-writeup prepare/apply handshake (posture B)."""

from __future__ import annotations

import json

from audit_core.phases.p8_reporting.report_proposals import (
    apply_report_writeups,
    prepare_report_writeup_tasks,
)

_PREP = {"meta": {"platform": "code4rena"}, "preFilled": [
    {"assignedId": "H-01", "severity": "High", "rootCause": "missing check",
     "recommendation": ""}]}


def test_prepare_builds_finding_and_summary_tasks():
    res = prepare_report_writeup_tasks(_PREP)
    assert res["taskCount"] == 2
    kinds = [t["kind"] for t in res["tasks"]]
    assert "finding" in kinds and "summary" in kinds
    finding = next(t for t in res["tasks"] if t["kind"] == "finding")
    assert finding["id"] == "H-01"
    assert "recommendation" in finding["targetFields"]
    assert "description" in finding["targetFields"]


def test_prepare_empty_without_findings():
    assert prepare_report_writeup_tasks({})["taskCount"] == 0


def test_apply_fills_blank_prose_only():
    report = {"executiveSummary": "", "findings": [
        {"id": "H-01", "title": "x", "recommendation": "", "description": "",
         "impact": "human wrote impact"}]}
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "add the check",
         "description": "narrative", "impact": "AGENT CLOBBER?"},
        {"id": "summary", "executiveSummary": "3 highs found"}])
    f = res["report"]["findings"][0]
    assert f["recommendation"] == "add the check"
    assert f["description"] == "narrative"
    assert f["impact"] == "human wrote impact"  # preserved
    assert res["report"]["executiveSummary"] == "3 highs found"


def test_apply_skips_unknown_finding():
    res = apply_report_writeups({"findings": []},
                                [{"id": "Z-99", "title": "x"}])
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0]["reason"] == "unknown report finding id"


def test_apply_writes_artifacts(tmp_path):
    report = {"findings": [{"id": "H-01", "recommendation": ""}]}
    apply_report_writeups(report, [{"id": "H-01", "recommendation": "fix it"}],
                          output_dir=tmp_path)
    assert (tmp_path / "report.json").is_file()
    applied = json.loads((tmp_path / "report-writeups-applied.json").read_text())
    assert applied["appliedCount"] == 1


def test_report_finding_has_description_field():
    # regression: description was dropped by polish_findings before #1664
    from audit_core.models import ReportFinding
    assert "description" in ReportFinding.__dataclass_fields__
