"""Tests for the Phase 8.6 disclosure & embargo workflow."""

from __future__ import annotations

import json
import sys

from audit_core.phases.p8_reporting.disclosure_embargo import run_disclosure_embargo
from audit_core.render import render

_TRIAGED = {
    "findings": [
        {"id": "H-01", "severity": "High"},
        {"id": "M-01", "severity": "Medium"},
        {"id": "L-01", "severity": "Low"},
    ]
}


def test_default_embargo_per_severity():
    res = run_disclosure_embargo(_TRIAGED)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["H-01"]["embargoDays"] == 90
    assert by_id["M-01"]["embargoDays"] == 60
    assert by_id["L-01"]["embargoDays"] == 30
    assert res["maxEmbargoDays"] == 90
    # Sorted most-severe first.
    assert res["embargoes"][0]["findingId"] == "H-01"


def test_engagement_terms_embargo_scales():
    terms = {"disclosure": {"policy": "embargoed", "embargoDays": 30,
                            "securityContact": "sec@vendor.io",
                            "publicationRights": "auditor"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    by_id = {e["findingId"]: e for e in res["embargoes"]}
    assert by_id["H-01"]["embargoDays"] == 30      # base
    assert by_id["M-01"]["embargoDays"] == 20      # 2/3
    assert by_id["L-01"]["embargoDays"] == 10      # 1/3
    assert "sec@vendor.io" in res["parties"]


def test_absolute_dates_and_gate_closed():
    res = run_disclosure_embargo(
        _TRIAGED, report_date="2026-01-01", today="2026-02-01",
    )
    # public release is 2026-01-01 + 90d; today is well before it.
    assert res["readyForPublic"] is False
    h = next(e for e in res["embargoes"] if e["findingId"] == "H-01")
    assert h["publicOn"] == "2026-04-01"
    pr = next(t for t in res["timeline"] if t["milestone"] == "public-release")
    assert pr["date"] == "2026-04-01"


def test_gate_opens_after_embargo():
    res = run_disclosure_embargo(
        _TRIAGED, report_date="2026-01-01", today="2026-06-01",
    )
    assert res["readyForPublic"] is True
    assert ">=" in res["gateRationale"]


def test_immediate_policy_no_embargo():
    terms = {"disclosure": {"policy": "immediate"}}
    res = run_disclosure_embargo(_TRIAGED, terms)
    assert res["maxEmbargoDays"] == 0
    assert res["readyForPublic"] is True
    assert all(e["embargoDays"] == 0 for e in res["embargoes"])


def test_missing_dates_gate_closed_with_hint():
    res = run_disclosure_embargo(_TRIAGED)
    assert res["readyForPublic"] is False
    assert "report-date" in res["gateRationale"]


def test_empty_findings_safe():
    res = run_disclosure_embargo({"findings": []})
    assert res["embargoes"] == []
    assert res["maxEmbargoDays"] == 0


def test_invalid_date_is_ignored():
    res = run_disclosure_embargo(_TRIAGED, report_date="not-a-date", today="also-bad")
    assert res["readyForPublic"] is False
    assert all(e["publicOn"] == "" for e in res["embargoes"])


def test_render_markdown():
    res = run_disclosure_embargo(_TRIAGED, report_date="2026-01-01", today="2026-02-01")
    md = render("disclosure.json", res)
    assert "# Disclosure & Embargo Plan" in md
    assert "CLOSED" in md


def test_cli_disclosure(tmp_path, monkeypatch):
    from audit_core.cli import main

    out = tmp_path / "out"
    p7 = out / "p7_severity_triage"
    p7.mkdir(parents=True)
    (p7 / "triaged-findings.json").write_text(json.dumps(_TRIAGED))

    repo = tmp_path / "repo"
    repo.mkdir()
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "disclosure", str(repo), "--output-dir", str(out),
         "--report-date", "2026-01-01", "--today", "2026-06-01", "--markdown"],
    )
    main()
    artefact = out / "p8_reporting" / "disclosure.json"
    assert artefact.is_file()
    data = json.loads(artefact.read_text())
    assert data["readyForPublic"] is True
    assert (out / "p8_reporting" / "disclosure.md").is_file()


def test_artefact_passes_validate(tmp_path):
    from audit_core.validate import validate_audit_output

    out = tmp_path / "out"
    p8 = out / "p8_reporting"
    p8.mkdir(parents=True)
    res = run_disclosure_embargo(_TRIAGED, report_date="2026-01-01", today="2026-02-01")
    (p8 / "disclosure.json").write_text(json.dumps(res, indent=2))
    report = validate_audit_output(out)
    bad = [
        i for i in report["issues"]
        if i["artefact"].endswith("disclosure.json") and i["severity"] == "error"
    ]
    assert bad == []
