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


def test_apply_does_not_mutate_caller_report():
    # #1788: apply must not mutate the caller's input dict (never-mutate-input
    # discipline). Fills land on the returned/persisted copy only.
    report = {"executiveSummary": "", "findings": [
        {"id": "H-01", "recommendation": ""}]}
    original_finding = report["findings"][0]
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "add the check"},
        {"id": "summary", "executiveSummary": "written"}])
    # caller's dict and its finding dict are untouched
    assert report["executiveSummary"] == ""
    assert original_finding["recommendation"] == ""
    assert report["findings"][0] is original_finding
    # the returned copy carries the fills
    assert res["report"]["executiveSummary"] == "written"
    assert res["report"]["findings"][0]["recommendation"] == "add the check"
    assert res["report"]["findings"][0] is not original_finding


def test_prepare_apply_join_on_assigned_id():
    # #1788 verified-correct: prepare derives task ids from `assignedId`, which
    # polish_findings uses as ReportFinding.id, and apply matches on report id —
    # so a proposal keyed by the prepared task id lands on the right finding.
    prep = {"meta": {}, "preFilled": [
        {"assignedId": "H-01", "severity": "High", "recommendation": ""}]}
    tasks = prepare_report_writeup_tasks(prep)
    finding_task = next(t for t in tasks["tasks"] if t["kind"] == "finding")
    tid = finding_task["id"]
    assert tid == "H-01"
    report = {"findings": [{"id": tid, "recommendation": ""}]}
    res = apply_report_writeups(report, [{"id": tid, "recommendation": "fix"}])
    assert res["report"]["findings"][0]["recommendation"] == "fix"
    assert res["apply"]["appliedCount"] == 1


def test_apply_summary_skips_when_fully_written():
    # blank-only fill for the summary task: nothing overwritten when both
    # summary fields are already present (locks the "already written" skip).
    report = {"executiveSummary": "auditor wrote this",
              "systemOverview": "auditor overview", "findings": []}
    res = apply_report_writeups(report, [
        {"id": "summary", "executiveSummary": "CLOBBER?",
         "systemOverview": "CLOBBER?"}])
    assert res["report"]["executiveSummary"] == "auditor wrote this"
    assert res["report"]["systemOverview"] == "auditor overview"
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0] == {
        "id": "summary", "reason": "already written"}


def test_apply_finding_skips_when_no_blank_fields():
    # blank-only fill for a finding: a fully-written finding is left intact
    # (locks the "no blank fields to fill" skip).
    report = {"findings": [
        {"id": "H-01", "title": "t", "impact": "i", "description": "d",
         "attackScenario": "a", "recommendation": "r"}]}
    res = apply_report_writeups(report, [
        {"id": "H-01", "recommendation": "CLOBBER", "impact": "CLOBBER"}])
    f = res["report"]["findings"][0]
    assert f["recommendation"] == "r"
    assert f["impact"] == "i"
    assert res["apply"]["appliedCount"] == 0
    assert res["apply"]["skipped"][0] == {
        "id": "H-01", "reason": "no blank fields to fill"}
