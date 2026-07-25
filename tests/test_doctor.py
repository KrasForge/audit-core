"""Tests for ``audit-core doctor`` — the cross-artefact consistency linter."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.doctor import RED, YELLOW, format_report, run_doctor
from audit_core.init import init_output


def _clean_run(tmp_path: Path) -> Path:
    """A fully-populated, internally-consistent run: doctor should find nothing.

    Every ``degraded``-carrying artefact is marked ``degraded=true`` so an empty
    payload is not ambiguous, and the manual-review→exploitation id-join fully
    resolves (every produced finding is read downstream).
    """
    out = tmp_path / "audit-output"
    init_output(out)
    _write(out / "p4_manual_review" / "findings.json", lambda d: d.__setitem__(
        "findings", [{"id": "F-1"}]))
    _write(out / "p6_exploit_development" / "validated-findings.json",
           lambda d: d.__setitem__("findings", [{"id": "V-1", "sourceId": "F-1"}]))
    for rel in (
        "p3_automated_triage/static-analysis.json",
        "p3_automated_triage/triage.json",
        "p5_dynamic_analysis/test-results.json",
        "p9_remediation/remediation-review.json",
    ):
        _write(out / rel, lambda d: d.__setitem__("degraded", True))
    return out


def _write(path: Path, mutate) -> None:
    data = json.loads(path.read_text())
    mutate(data)
    path.write_text(json.dumps(data))


class TestCleanRun:
    def test_clean_run_has_no_findings_and_exits_zero(self, tmp_path):
        result = run_doctor(_clean_run(tmp_path))
        assert result["findings"] == []
        assert result["redCount"] == 0
        assert result["yellowCount"] == 0

    def test_format_report_clean(self, tmp_path):
        result = run_doctor(_clean_run(tmp_path))
        assert "No cross-artefact consistency problems" in format_report(result)

    def test_empty_dir_is_not_an_error(self, tmp_path):
        # Nothing present → nothing to join or contradict; no blocking problem.
        result = run_doctor(tmp_path)
        assert result["redCount"] == 0


class TestContractMismatch:
    def test_undeclared_top_level_key_is_blocking(self, tmp_path):
        out = _clean_run(tmp_path)
        _write(out / "p8_reporting" / "report.json",
               lambda d: d.__setitem__("bogusKey", 1))
        result = run_doctor(out)
        assert result["redCount"] == 1
        f = next(f for f in result["findings"] if f["check"] == "contract")
        assert f["severity"] == RED
        assert f["artefact"] == "p8_reporting/report.json"
        assert "bogusKey" in f["message"]


class TestBrokenIdJoin:
    def test_zero_hit_rate_join_is_blocking(self, tmp_path):
        out = _clean_run(tmp_path)
        # validated-findings references a source id that no finding produced.
        _write(out / "p6_exploit_development" / "validated-findings.json",
               lambda d: d.__setitem__(
                   "findings", [{"id": "V-1", "sourceId": "DOES-NOT-EXIST"}]))
        result = run_doctor(out)
        joins = [f for f in result["findings"] if f["check"] == "id-join"]
        assert len(joins) == 1
        assert joins[0]["severity"] == RED
        assert "0% hit rate" in joins[0]["message"]
        assert result["redCount"] >= 1

    def test_partial_resolution_is_not_broken(self, tmp_path):
        out = _clean_run(tmp_path)
        # Two produced findings, one referenced → resolves, no broken-join error.
        _write(out / "p4_manual_review" / "findings.json",
               lambda d: d.__setitem__("findings", [{"id": "F-1"}, {"id": "F-2"}]))
        result = run_doctor(out)
        assert not [f for f in result["findings"] if f["check"] == "id-join"]


class TestDeadOutput:
    def test_unreferenced_produced_id_is_advisory(self, tmp_path):
        out = _clean_run(tmp_path)
        _write(out / "p4_manual_review" / "findings.json",
               lambda d: d.__setitem__("findings", [{"id": "F-1"}, {"id": "F-2"}]))
        result = run_doctor(out)
        dead = [f for f in result["findings"] if f["check"] == "dead-output"]
        assert len(dead) == 1
        assert dead[0]["severity"] == YELLOW
        assert "F-2" in dead[0]["message"]
        # Advisory only — does not gate.
        assert result["redCount"] == 0


class TestDegradedVsClean:
    def test_empty_and_not_degraded_is_advisory(self, tmp_path):
        out = _clean_run(tmp_path)
        # An empty static-analysis with degraded=false reads as "clean" but may
        # be a skipped tool.
        _write(out / "p3_automated_triage" / "static-analysis.json",
               lambda d: (d.__setitem__("runs", []), d.__setitem__("degraded", False)))
        result = run_doctor(out)
        deg = [f for f in result["findings"] if f["check"] == "degraded"]
        assert len(deg) == 1
        assert deg[0]["severity"] == YELLOW
        assert deg[0]["artefact"] == "p3_automated_triage/static-analysis.json"
        assert result["redCount"] == 0

    def test_empty_but_degraded_true_is_clean(self, tmp_path):
        out = _clean_run(tmp_path)
        _write(out / "p3_automated_triage" / "static-analysis.json",
               lambda d: (d.__setitem__("runs", []), d.__setitem__("degraded", True)))
        result = run_doctor(out)
        assert not [f for f in result["findings"] if f["check"] == "degraded"]

    def test_nonempty_payload_is_clean(self, tmp_path):
        out = _clean_run(tmp_path)
        _write(out / "p5_dynamic_analysis" / "test-results.json",
               lambda d: (d.__setitem__("testRuns", [{"tool": "forge"}]),
                          d.__setitem__("degraded", False)))
        result = run_doctor(out)
        assert not [f for f in result["findings"]
                    if f["artefact"].endswith("test-results.json")]


class TestReportFormatting:
    def test_report_groups_by_severity(self, tmp_path):
        out = _clean_run(tmp_path)
        _write(out / "p8_reporting" / "report.json",
               lambda d: d.__setitem__("bogusKey", 1))
        _write(out / "p3_automated_triage" / "static-analysis.json",
               lambda d: (d.__setitem__("runs", []), d.__setitem__("degraded", False)))
        text = format_report(run_doctor(out))
        assert "🔴" in text
        assert "🟡" in text
        assert "blocking" in text


# ── #2218 — the triage→exploitation join, built from REAL phase output ───


def test_triage_to_exploitation_join_resolves_on_real_phase_output(tmp_path: Path):
    """`TriagedFinding.sourceId` carries the *p4* finding id (copied verbatim
    from the p6 record's own back-ref), but the join resolved it against p6
    `validated-findings.json` **ids** — two namespaces that never intersect. So
    doctor reported a RED broken join on every complete pipeline run, which
    trains readers to ignore a check whose whole job is catching real 0%-hit-rate
    joins.

    Built from real 7C output (`assign_severity` on a p6-shaped artefact) rather
    than hand-written fixtures, so the id contract is exercised end to end —
    `tests/test_doctor.py`'s other join fixtures are hand-built, which is exactly
    why no test caught this. (#2218)
    """
    from dataclasses import asdict

    from audit_core.phases.p7_severity_triage.manual_severity_judgment import (
        assign_severity,
    )

    # The canonical p4 → p6 → p7 chain: F-01 → CAND-001 → triaged.
    validated = {"findings": [{
        "id": "CAND-001", "sourceId": "F-01", "sourcePhase": "p4_manual_review",
        "title": "Reentrancy in withdraw", "severity": "high",
        "classification": "theft",
    }]}
    triaged = assign_severity({"findings": []}, {"findings": []}, validated)
    assert triaged, "assign_severity produced no records"
    # The contract this join rests on: `id` carries the p6 candidate id forward,
    # `sourceId` is the original p4 back-ref.
    assert triaged[0].id == "CAND-001"
    assert triaged[0].sourceId == "F-01"

    out = tmp_path / "audit-output"
    (out / "p6_exploit_development").mkdir(parents=True)
    (out / "p7_severity_triage").mkdir(parents=True)
    (out / "p6_exploit_development" / "validated-findings.json").write_text(
        json.dumps(validated)
    )
    (out / "p7_severity_triage" / "triaged-findings.json").write_text(
        json.dumps({"findings": [asdict(t) for t in triaged]})
    )

    report = run_doctor(out)
    broken = [
        f for f in report["findings"]
        if f["check"] == "id-join" and "triage→exploitation" in f["message"]
    ]
    assert broken == [], [f["message"] for f in broken]


def test_report_to_triage_join_resolves_on_real_phase_output(tmp_path: Path):
    """The same copy propagates into p8 (`automated_report_prep` sets
    `sourceId` from the triaged record), so `report→triage` had the identical
    mismatch. Nothing noticed because p8's own resolver indexes both keys. (#2218)
    """
    out = tmp_path / "audit-output"
    (out / "p7_severity_triage").mkdir(parents=True)
    (out / "p8_reporting").mkdir(parents=True)
    (out / "p7_severity_triage" / "triaged-findings.json").write_text(json.dumps(
        {"findings": [{"id": "CAND-001", "sourceId": "F-01", "severity": "high"}]}
    ))
    (out / "p8_reporting" / "report.json").write_text(json.dumps(
        {"findings": [{"id": "H-01", "findingId": "CAND-001", "sourceId": "F-01"}]}
    ))

    report = run_doctor(out)
    broken = [
        f for f in report["findings"]
        if f["check"] == "id-join" and "report→triage" in f["message"]
    ]
    assert broken == [], [f["message"] for f in broken]


def test_a_genuinely_broken_join_is_still_red(tmp_path: Path):
    """The check must keep catching what it exists for."""
    out = tmp_path / "audit-output"
    (out / "p6_exploit_development").mkdir(parents=True)
    (out / "p7_severity_triage").mkdir(parents=True)
    (out / "p6_exploit_development" / "validated-findings.json").write_text(json.dumps(
        {"findings": [{"id": "CAND-001", "sourceId": "F-01"}]}
    ))
    (out / "p7_severity_triage" / "triaged-findings.json").write_text(json.dumps(
        {"findings": [{"id": "NOPE-999", "sourceId": "F-01", "severity": "high"}]}
    ))
    report = run_doctor(out)
    assert any(
        f["check"] == "id-join" and "triage→exploitation" in f["message"]
        and f["severity"] == RED
        for f in report["findings"]
    ), [f["message"] for f in report["findings"]]
