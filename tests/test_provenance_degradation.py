"""Tests for degradation provenance — "empty ≠ clean" guarantee (#1290)."""

from __future__ import annotations

from audit_core.models import RunProvenance, ToolRun
from audit_core.provenance import (
    build_provenance,
    derive_coverage_limitations,
    treat_as_unknown,
)
from audit_core.render import render, render_html

# ── model ──────────────────────────────────────────────────────────────────


def test_run_provenance_defaults() -> None:
    p = RunProvenance()
    assert p.toolsRun == []
    assert p.toolsSkipped == []
    assert p.degraded is False
    assert p.completeness == 1.0
    assert p.generatedAt == ""


def test_run_provenance_to_dict() -> None:
    p = RunProvenance(
        toolsRun=[ToolRun(name="slither", version="0.10", ok=True)],
        toolsSkipped=["mythril"],
        degraded=True,
        completeness=0.5,
        generatedAt="2026-07-11T00:00:00+00:00",
    )
    d = p.to_dict()
    assert d["toolsRun"][0]["name"] == "slither"
    assert d["toolsRun"][0]["ok"] is True
    assert d["toolsSkipped"] == ["mythril"]
    assert d["degraded"] is True
    assert d["completeness"] == 0.5


# ── build_provenance ────────────────────────────────────────────────────────


def test_build_full_run_not_degraded() -> None:
    p = build_provenance(
        tools_run=[("slither", "0.10", True), ("semgrep", "1.0", True)],
        tools_skipped=[],
    )
    assert p.degraded is False
    assert p.completeness == 1.0
    assert len(p.toolsRun) == 2
    assert p.generatedAt  # stamped


def test_build_skipped_is_degraded() -> None:
    p = build_provenance(
        tools_run=[("slither", "0.10", True)],
        tools_skipped=["mythril", "echidna"],
    )
    assert p.degraded is True
    # 1 succeeded out of 3 attempted+skipped
    assert p.completeness == round(1 / 3, 4)
    assert p.toolsSkipped == ["mythril", "echidna"]


def test_build_failed_tool_is_degraded() -> None:
    p = build_provenance(
        tools_run=[("slither", "0.10", True), ("mythril", "0.24", False)],
    )
    assert p.degraded is True
    assert p.completeness == 0.5


def test_build_nothing_expected_is_complete() -> None:
    p = build_provenance()
    assert p.degraded is False
    assert p.completeness == 1.0


def test_build_accepts_toolrun_dict_and_name() -> None:
    p = build_provenance(
        tools_run=[
            ToolRun(name="a", ok=True),
            {"name": "b", "version": "2", "ok": True},
            "c",  # bare name assumed ok
        ],
    )
    assert [t.name for t in p.toolsRun] == ["a", "b", "c"]
    assert all(t.ok for t in p.toolsRun)
    assert p.degraded is False


def test_build_generated_at_override() -> None:
    p = build_provenance(generated_at="2026-01-01T00:00:00+00:00")
    assert p.generatedAt == "2026-01-01T00:00:00+00:00"


# ── treat_as_unknown ────────────────────────────────────────────────────────


def test_treat_as_unknown_degraded_and_empty() -> None:
    p = build_provenance(tools_skipped=["slither"])
    assert treat_as_unknown(p, is_empty=True) is True


def test_treat_as_unknown_degraded_but_not_empty() -> None:
    p = build_provenance(tools_skipped=["slither"])
    assert treat_as_unknown(p, is_empty=False) is False


def test_treat_as_unknown_clean_empty_is_clean() -> None:
    p = build_provenance(tools_run=[("slither", "0.10", True)])
    assert treat_as_unknown(p, is_empty=True) is False


def test_treat_as_unknown_accepts_dict() -> None:
    assert treat_as_unknown({"degraded": True}, is_empty=True) is True
    assert treat_as_unknown({"degraded": False}, is_empty=True) is False


def test_treat_as_unknown_none() -> None:
    assert treat_as_unknown(None, is_empty=True) is False


# ── derive_coverage_limitations ─────────────────────────────────────────────


def test_derive_only_degraded_phases_contribute() -> None:
    provs = {
        "p3_automated_triage": build_provenance(tools_skipped=["mythril"]),
        "p5_dynamic_analysis": build_provenance(tools_run=[("forge", "1", True)]),
    }
    lines = derive_coverage_limitations(provs)
    assert len(lines) == 1
    assert "p3_automated_triage" in lines[0]
    assert "mythril" in lines[0]


def test_derive_sorted_and_stable() -> None:
    provs = {
        "p5_dynamic_analysis": build_provenance(tools_skipped=["echidna"]),
        "p3_automated_triage": build_provenance(tools_skipped=["mythril"]),
    }
    lines = derive_coverage_limitations(provs)
    assert len(lines) == 2
    assert lines[0].startswith("p3_automated_triage")
    assert lines[1].startswith("p5_dynamic_analysis")


def test_derive_reports_failed_tools() -> None:
    provs = {
        "p3_automated_triage": build_provenance(
            tools_run=[("slither", "0.10", False)],
        ),
    }
    lines = derive_coverage_limitations(provs)
    assert "slither" in lines[0]
    assert "failed" in lines[0]


def test_derive_empty_when_all_clean() -> None:
    provs = {"p3": build_provenance(tools_run=[("slither", "0.10", True)])}
    assert derive_coverage_limitations(provs) == []


# ── report rendering ────────────────────────────────────────────────────────


def test_report_renders_coverage_section_from_provenance() -> None:
    data = {
        "meta": {"auditor": "x"},
        "provenance": {
            "toolsRun": [{"name": "slither", "version": "0.10", "ok": True}],
            "toolsSkipped": ["mythril"],
            "degraded": True,
            "completeness": 0.5,
            "generatedAt": "2026-07-11T00:00:00+00:00",
        },
    }
    md = render("report.json", data)
    assert "Coverage & Limitations" in md
    assert "mythril" in md
    assert "unverified" in md


def test_report_renders_coverage_section_from_meta_prose() -> None:
    data = {
        "meta": {
            "auditor": "x",
            "coverageLimitations": ["Dynamic analysis did not run."],
        },
    }
    md = render("report.json", data)
    assert "Coverage & Limitations" in md
    assert "Dynamic analysis did not run." in md


def test_report_no_coverage_section_when_clean() -> None:
    data = {
        "meta": {"auditor": "x"},
        "provenance": {"degraded": False, "completeness": 1.0},
    }
    md = render("report.json", data)
    assert "Coverage & Limitations" not in md


def test_report_html_renders_coverage_section() -> None:
    data = {
        "meta": {"auditor": "x"},
        "provenance": {
            "toolsRun": [],
            "toolsSkipped": ["mythril"],
            "degraded": True,
            "completeness": 0.0,
            "generatedAt": "",
        },
    }
    html = render_html("report.json", data)
    assert "Coverage &amp; Limitations" in html
    assert "mythril" in html
