"""Tests for Phase 3.2.4 — Triage Output."""

from __future__ import annotations

import json

import pytest

from audit_core.models import (
    ConfirmedLead,
    DismissedItem,
    ExtraReviewTarget,
    SuspiciousItem,
    Triage,
)
from audit_core.phases.p3_automated_triage.triage_output import (
    build_review_queue_additions,
    compute_stats,
    generate_summary_report,
    run_phase3_synthesis,
    run_triage_output,
    validate_triage,
)

# ── helpers ────────────────────────────────────────────────────────────────

def _triage_dict(confirmed=None, suspicious=None, dismissed=None, extra=None, notes=""):
    return {
        "confirmedLeads": confirmed or [],
        "suspicious": suspicious or [],
        "dismissed": dismissed or [],
        "extraReviewTargets": extra or [],
        "notes": notes,
    }


def _confirmed(detector="det", file="src/V.sol", line=10, cluster="", reason="r"):
    return {"detector": detector, "file": file, "line": line,
            "matchesRiskCluster": cluster, "reason": reason}


def _suspicious(detector="det", file="src/V.sol", line=10, reason="sus"):
    return {"detector": detector, "file": file, "line": line, "reason": reason}


def _dismissed(detector="det", file="src/V.sol", line=10, reason="fp"):
    return {"detector": detector, "file": file, "line": line,
            "dismissalReason": reason}


def _extra(file="src/X.sol", function="", reason="extra"):
    return {"file": file, "function": function, "reason": reason}


def _triage_obj(**kwargs):
    """Build a Triage object from kwargs."""
    return Triage(
        confirmedLeads=[ConfirmedLead(**c) for c in kwargs.get("confirmed", [])],
        suspicious=[SuspiciousItem(**s) for s in kwargs.get("suspicious", [])],
        dismissed=[DismissedItem(**d) for d in kwargs.get("dismissed", [])],
        extraReviewTargets=[ExtraReviewTarget(**e) for e in kwargs.get("extra", [])],
        notes=kwargs.get("notes", ""),
    )


# ── validate_triage ───────────────────────────────────────────────────────


class TestValidateTriage:
    def test_valid(self):
        t = _triage_dict(
            confirmed=[_confirmed()],
            suspicious=[_suspicious()],
            dismissed=[_dismissed()],
            extra=[_extra()],
        )
        assert validate_triage(t) == []

    def test_empty_valid(self):
        assert validate_triage(_triage_dict()) == []

    def test_missing_keys(self):
        warnings = validate_triage({})
        assert len(warnings) == 4
        assert any("confirmedLeads" in w for w in warnings)
        assert any("suspicious" in w for w in warnings)
        assert any("dismissed" in w for w in warnings)
        assert any("extraReviewTargets" in w for w in warnings)

    def test_not_list(self):
        t = {"confirmedLeads": "bad", "suspicious": [], "dismissed": [], "extraReviewTargets": []}
        warnings = validate_triage(t)
        assert any("not a list" in w for w in warnings)

    def test_confirmed_missing_fields(self):
        t = _triage_dict(confirmed=[{"detector": "", "file": "", "line": 0, "matchesRiskCluster": "", "reason": ""}])
        warnings = validate_triage(t)
        assert any("missing detector" in w for w in warnings)
        assert any("missing file" in w for w in warnings)
        assert any("missing reason" in w for w in warnings)

    def test_suspicious_missing_fields(self):
        t = _triage_dict(suspicious=[{"detector": "", "file": "", "line": 0, "reason": ""}])
        warnings = validate_triage(t)
        assert any("missing detector" in w for w in warnings)

    def test_dismissed_missing_reason(self):
        t = _triage_dict(dismissed=[{"detector": "", "file": "", "line": 0, "dismissalReason": ""}])
        warnings = validate_triage(t)
        assert any("missing dismissalReason" in w for w in warnings)

    def test_extra_missing_file(self):
        t = _triage_dict(extra=[{"file": "", "function": "", "reason": ""}])
        warnings = validate_triage(t)
        assert any("missing file" in w for w in warnings)


# ── compute_stats ──────────────────────────────────────────────────────────


class TestComputeStats:
    def test_empty(self):
        t = Triage()
        stats = compute_stats(t)
        assert stats["totalFindings"] == 0
        assert stats["confirmedLeads"] == 0
        assert stats["suspicious"] == 0
        assert stats["dismissed"] == 0
        assert stats["extraReviewTargets"] == 0
        assert stats["uniqueFiles"] == 0
        assert stats["uniqueDetectors"] == 0
        assert stats["riskClustersMatched"] == []
        assert stats["falsePositiveRate"] == 0.0

    def test_counts(self):
        t = _triage_obj(
            confirmed=[_confirmed(), _confirmed(detector="b", file="src/B.sol")],
            suspicious=[_suspicious()],
            dismissed=[_dismissed(), _dismissed(detector="c")],
            extra=[_extra()],
        )
        stats = compute_stats(t)
        assert stats["totalFindings"] == 5
        assert stats["confirmedLeads"] == 2
        assert stats["suspicious"] == 1
        assert stats["dismissed"] == 2
        assert stats["extraReviewTargets"] == 1

    def test_unique_files(self):
        t = _triage_obj(
            confirmed=[_confirmed(file="a.sol"), _confirmed(file="b.sol")],
            suspicious=[_suspicious(file="a.sol")],
            dismissed=[_dismissed(file="c.sol")],
        )
        stats = compute_stats(t)
        assert stats["uniqueFiles"] == 3  # a.sol, b.sol, c.sol

    def test_unique_detectors(self):
        t = _triage_obj(
            confirmed=[_confirmed(detector="x"), _confirmed(detector="y")],
            suspicious=[_suspicious(detector="x")],
        )
        stats = compute_stats(t)
        assert stats["uniqueDetectors"] == 2

    def test_risk_clusters(self):
        t = _triage_obj(
            confirmed=[
                _confirmed(cluster="reentrancy"),
                _confirmed(cluster="access-control"),
                _confirmed(cluster="reentrancy"),  # dupe
            ],
        )
        stats = compute_stats(t)
        assert stats["riskClustersMatched"] == ["access-control", "reentrancy"]

    def test_fp_rate(self):
        t = _triage_obj(
            confirmed=[_confirmed()],
            dismissed=[_dismissed(), _dismissed(detector="b"), _dismissed(detector="c")],
        )
        stats = compute_stats(t)
        # 3 dismissed / 4 total = 75%
        assert stats["falsePositiveRate"] == 75.0


# ── generate_summary_report ───────────────────────────────────────────────


class TestGenerateSummaryReport:
    def test_empty(self):
        t = Triage()
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "# Scanner Triage Summary" in report
        assert "No confirmed leads" in report
        assert "No suspicious items" in report
        assert "No dismissed items" in report
        assert "No extra review targets" in report

    def test_with_data(self):
        t = _triage_obj(
            confirmed=[_confirmed(detector="reent", file="V.sol", line=42, cluster="reentrancy", reason="matches cluster")],
            suspicious=[_suspicious(detector="arb", file="X.sol", line=5, reason="unclear")],
            dismissed=[_dismissed(detector="naming", file="Y.sol", line=1, reason="style only")],
            extra=[_extra(file="Z.sol", function="withdraw", reason="not on queue")],
            notes="test note",
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)

        assert "[Detector: reent]" in report
        assert "V.sol:42" in report
        assert "reentrancy" in report
        assert "[Detector: arb]" in report
        assert "unclear" in report
        assert "[Detector: naming]" in report
        assert "style only" in report
        assert "Z.sol" in report
        assert "withdraw" in report
        assert "test note" in report

    def test_statistics_section(self):
        t = _triage_obj(
            confirmed=[_confirmed()],
            suspicious=[_suspicious()],
            dismissed=[_dismissed()],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "Total findings processed" in report
        assert "False positive rate" in report

    def test_risk_clusters_shown(self):
        t = _triage_obj(
            confirmed=[_confirmed(cluster="reentrancy")],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "Risk clusters matched" in report
        assert "reentrancy" in report

    def test_no_risk_clusters_not_shown(self):
        t = _triage_obj(confirmed=[_confirmed(cluster="")])
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "Risk clusters matched" not in report


# ── build_review_queue_additions ───────────────────────────────────────────


class TestBuildReviewQueueAdditions:
    def test_empty(self):
        t = Triage()
        assert build_review_queue_additions(t) == []

    def test_confirmed_leads(self):
        t = _triage_obj(
            confirmed=[_confirmed(file="src/V.sol", line=42, reason="risk cluster match")],
        )
        additions = build_review_queue_additions(t)
        assert len(additions) == 1
        assert additions[0]["priority"] == 1
        assert "src/V.sol:42" == additions[0]["entryPoint"]
        assert additions[0]["source"] == "triage-confirmed"

    def test_extra_targets(self):
        t = _triage_obj(
            extra=[_extra(file="src/X.sol", function="withdraw", reason="scanner found")],
        )
        additions = build_review_queue_additions(t)
        assert len(additions) == 1
        assert additions[0]["priority"] == 2
        assert "withdraw" in additions[0]["entryPoint"]
        assert additions[0]["source"] == "triage-extra"

    def test_dedup_by_file(self):
        t = _triage_obj(
            confirmed=[
                _confirmed(file="src/V.sol", line=10),
                _confirmed(file="src/V.sol", line=20),
            ],
        )
        additions = build_review_queue_additions(t)
        assert len(additions) == 1

    def test_confirmed_before_extra(self):
        t = _triage_obj(
            confirmed=[_confirmed(file="src/V.sol")],
            extra=[_extra(file="src/V.sol")],
        )
        additions = build_review_queue_additions(t)
        assert len(additions) == 1
        assert additions[0]["source"] == "triage-confirmed"

    def test_extra_without_function(self):
        t = _triage_obj(
            extra=[_extra(file="src/X.sol", function="", reason="r")],
        )
        additions = build_review_queue_additions(t)
        assert additions[0]["entryPoint"] == "src/X.sol"


# ── run_triage_output (orchestrator) ───────────────────────────────────────


class TestRunTriageOutput:
    def test_empty_inputs(self, tmp_path):
        result = run_triage_output(_triage_dict(), output_dir=tmp_path)
        assert isinstance(result, Triage)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.dismissed == []
        assert result.extraReviewTargets == []

    def test_passthrough(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(detector="a", reason="r")],
            suspicious=[_suspicious(detector="b")],
            dismissed=[_dismissed(detector="c", reason="fp")],
            extra=[_extra(file="d.sol")],
            notes="note",
        )
        result = run_triage_output(triage, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].detector == "a"
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 1
        assert len(result.extraReviewTargets) == 1
        assert result.notes == "note"

    def test_writes_summary_report(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(reason="risk")],
        )
        run_triage_output(triage, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        assert raw_dir.exists()
        summary_files = list(raw_dir.glob("triage-summary*"))
        assert len(summary_files) >= 1
        content = summary_files[0].read_text()
        assert "Scanner Triage Summary" in content

    def test_writes_stats(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(reason="r")],
            dismissed=[_dismissed(reason="fp")],
        )
        run_triage_output(triage, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        stats_files = list(raw_dir.glob("triage-stats*"))
        assert len(stats_files) >= 1
        stats = json.loads(stats_files[0].read_text())
        assert stats["totalFindings"] == 2
        assert stats["confirmedLeads"] == 1
        assert stats["dismissed"] == 1

    def test_writes_review_queue_additions(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(file="src/V.sol", reason="risk cluster")],
        )
        run_triage_output(triage, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        rq_files = list(raw_dir.glob("triage-review-queue-additions*"))
        assert len(rq_files) >= 1
        rq = json.loads(rq_files[0].read_text())
        assert len(rq) == 1
        assert rq[0]["source"] == "triage-confirmed"

    def test_writes_validation_warnings(self, tmp_path):
        triage = {"confirmedLeads": [{"detector": "", "file": "", "line": 0,
                                       "matchesRiskCluster": "", "reason": ""}],
                   "suspicious": [], "dismissed": [], "extraReviewTargets": []}
        run_triage_output(triage, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        warn_files = list(raw_dir.glob("triage-validation-warnings*"))
        assert len(warn_files) >= 1
        content = warn_files[0].read_text()
        assert "missing" in content

    def test_no_validation_warnings_file_when_clean(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(detector="a", file="f.sol", reason="r")],
        )
        run_triage_output(triage, output_dir=tmp_path)
        raw_dir = tmp_path / "raw"
        warn_files = list(raw_dir.glob("triage-validation-warnings*"))
        assert len(warn_files) == 0

    def test_to_dict_json_serializable(self, tmp_path):
        triage = _triage_dict(
            confirmed=[_confirmed(reason="r")],
            suspicious=[_suspicious()],
            dismissed=[_dismissed(reason="fp")],
            extra=[_extra()],
        )
        result = run_triage_output(triage, output_dir=tmp_path)
        raw = json.dumps(result.to_dict())
        loaded = json.loads(raw)
        assert "confirmedLeads" in loaded
        assert "suspicious" in loaded
        assert "dismissed" in loaded
        assert "extraReviewTargets" in loaded

    def test_mixed_scenario(self, tmp_path):
        triage = _triage_dict(
            confirmed=[
                _confirmed(detector="reent", file="src/V.sol", line=42,
                           cluster="reentrancy", reason="matches cluster"),
                _confirmed(detector="arb", file="src/W.sol", line=5,
                           reason="critical function"),
            ],
            suspicious=[
                _suspicious(detector="x", file="src/A.sol", reason="unclear"),
            ],
            dismissed=[
                _dismissed(detector="naming", file="src/B.sol", reason="style"),
                _dismissed(detector="solc", file="src/C.sol", reason="pragma"),
            ],
            extra=[
                _extra(file="src/New.sol", function="foo", reason="not on queue"),
            ],
            notes="Phase 3.2.3 dismissed 5 findings.",
        )
        result = run_triage_output(triage, output_dir=tmp_path)

        assert len(result.confirmedLeads) == 2
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 2
        assert len(result.extraReviewTargets) == 1

        # Check summary report exists and has all sections
        raw_dir = tmp_path / "raw"
        summary_files = list(raw_dir.glob("triage-summary*"))
        content = summary_files[0].read_text()
        assert "Confirmed Leads" in content
        assert "Suspicious" in content
        assert "Dismissed" in content
        assert "Extra Review Targets" in content
        assert "reentrancy" in content

        # Check stats
        stats_files = list(raw_dir.glob("triage-stats*"))
        stats = json.loads(stats_files[0].read_text())
        assert stats["totalFindings"] == 5
        assert stats["falsePositiveRate"] == 40.0
        assert "reentrancy" in stats["riskClustersMatched"]

        # Check review queue additions
        rq_files = list(raw_dir.glob("triage-review-queue-additions*"))
        rq = json.loads(rq_files[0].read_text())
        # 2 confirmed (V.sol, W.sol) + 1 extra (New.sol)
        assert len(rq) == 3


# ── CLI parser ─────────────────────────────────────────────────────────────


class TestTriageOutputCLI:
    def test_parser_has_triage_output(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "triage-output", "--help"]
            from audit_core.cli import main
            main()

    def test_parser_alias(self):
        import sys
        with pytest.raises(SystemExit):
            sys.argv = ["audit-core", "tout", "--help"]
            from audit_core.cli import main
            main()


# ── per-detector hit rate tests ──────────────────────────────────────────


class TestDetectorHitRates:
    """Tests for detectorHitRates in compute_stats."""

    def test_single_detector_confirmed(self):
        t = _triage_obj(
            confirmed=[_confirmed(detector="reentrancy-eth")],
        )
        stats = compute_stats(t)
        hr = stats["detectorHitRates"]
        assert "reentrancy-eth" in hr
        assert hr["reentrancy-eth"]["confirmed"] == 1
        assert hr["reentrancy-eth"]["suspicious"] == 0
        assert hr["reentrancy-eth"]["dismissed"] == 0
        assert hr["reentrancy-eth"]["total"] == 1
        assert hr["reentrancy-eth"]["precision"] == 100.0

    def test_single_detector_dismissed(self):
        t = _triage_obj(
            dismissed=[_dismissed(detector="constant-function-asm")],
        )
        stats = compute_stats(t)
        hr = stats["detectorHitRates"]
        assert "constant-function-asm" in hr
        assert hr["constant-function-asm"]["precision"] == 0.0

    def test_mixed_detectors(self):
        t = _triage_obj(
            confirmed=[_confirmed(detector="reentrancy-eth")],
            suspicious=[_suspicious(detector="reentrancy-eth")],
            dismissed=[_dismissed(detector="reentrancy-eth")],
        )
        stats = compute_stats(t)
        hr = stats["detectorHitRates"]
        det = hr["reentrancy-eth"]
        assert det["confirmed"] == 1
        assert det["suspicious"] == 1
        assert det["dismissed"] == 1
        assert det["total"] == 3
        assert det["precision"] == round(1 / 3 * 100, 1)

    def test_multiple_detectors(self):
        t = _triage_obj(
            confirmed=[
                _confirmed(detector="reentrancy-eth"),
                _confirmed(detector="unprotected-upgrade"),
            ],
            dismissed=[_dismissed(detector="reentrancy-eth")],
        )
        stats = compute_stats(t)
        hr = stats["detectorHitRates"]
        assert len(hr) == 2
        assert hr["reentrancy-eth"]["precision"] == 50.0
        assert hr["unprotected-upgrade"]["precision"] == 100.0

    def test_empty_triage_no_hit_rates(self):
        t = _triage_obj()
        stats = compute_stats(t)
        assert stats["detectorHitRates"] == {}

    def test_hit_rates_in_summary_report(self):
        t = _triage_obj(
            confirmed=[_confirmed(detector="reentrancy-eth")],
            dismissed=[_dismissed(detector="reentrancy-eth")],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "Per-Detector Hit Rates" in report
        assert "reentrancy-eth" in report
        assert "Precision" in report


class TestCategoryConfidenceInReport:
    """Tests for category/confidence display in summary report."""

    def test_category_shown_in_confirmed(self):
        t = _triage_obj(
            confirmed=[{**_confirmed(), "category": "DASP-1: Reentrancy", "confidence": 0.45, "correlationGroup": ""}],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "DASP-1: Reentrancy" in report

    def test_confidence_shown_in_confirmed(self):
        t = _triage_obj(
            confirmed=[{**_confirmed(), "category": "", "confidence": 0.73, "correlationGroup": ""}],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "0.73" in report

    def test_no_confidence_when_zero(self):
        t = _triage_obj(
            confirmed=[{**_confirmed(), "category": "", "confidence": 0.0, "correlationGroup": ""}],
        )
        stats = compute_stats(t)
        report = generate_summary_report(t, stats)
        assert "confidence" not in report.lower() or "0.0" not in report


# ── validate_triage robustness (null / non-list values) ────────────────────


class TestValidateTriageRobustness:
    """Regression: validate_triage must flag malformed input, not crash on it."""

    def test_null_confirmed_list_does_not_crash(self):
        # Present-but-null key: triage.get(key, []) returns None -> enumerate(None)
        # previously raised TypeError on exactly the malformed input we flag.
        t = {"confirmedLeads": None, "suspicious": [], "dismissed": [], "extraReviewTargets": []}
        warnings = validate_triage(t)
        assert any("confirmedLeads is not a list" in w for w in warnings)

    def test_all_null_lists_do_not_crash(self):
        t = {"confirmedLeads": None, "suspicious": None, "dismissed": None, "extraReviewTargets": None}
        warnings = validate_triage(t)
        # each null key flagged as "not a list", none of the iteration loops crash
        assert sum("is not a list" in w for w in warnings) == 4

    def test_scalar_list_value_does_not_crash(self):
        # A non-iterable scalar (int) would blow up enumerate() before the fix.
        t = {"confirmedLeads": 5, "suspicious": [], "dismissed": [], "extraReviewTargets": []}
        warnings = validate_triage(t)
        assert any("confirmedLeads is not a list" in w for w in warnings)

    def test_null_dismissed_and_extra_do_not_crash(self):
        t = {"confirmedLeads": [], "suspicious": [], "dismissed": None, "extraReviewTargets": None}
        warnings = validate_triage(t)
        assert any("dismissed is not a list" in w for w in warnings)
        assert any("extraReviewTargets is not a list" in w for w in warnings)


# ── run_triage_output reconstruction robustness ─────────────────────────────


class TestRunTriageOutputRobustness:
    """Regression: reconstruction survives null lists, version drift, junk items."""

    def test_null_lists_reconstruct_empty(self, tmp_path):
        # ConfirmedLead(**c) for c in triage.get(...,[]) previously crashed when
        # a key was present-but-null. Should degrade to empty lists instead.
        triage = {"confirmedLeads": None, "suspicious": None,
                  "dismissed": None, "extraReviewTargets": None, "notes": ""}
        result = run_triage_output(triage, output_dir=tmp_path)
        assert isinstance(result, Triage)
        assert result.confirmedLeads == []
        assert result.suspicious == []
        assert result.dismissed == []
        assert result.extraReviewTargets == []

    def test_unknown_field_is_dropped(self, tmp_path):
        # Version drift: a persisted lead carries a field the dataclass no longer
        # declares. Splatting it raised TypeError before the field filter.
        lead = _confirmed(detector="reent", file="src/V.sol", reason="r")
        lead["someRemovedField"] = "legacy"
        lead["anotherUnknown"] = 123
        triage = _triage_dict(confirmed=[lead])
        result = run_triage_output(triage, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].detector == "reent"
        assert result.confirmedLeads[0].reason == "r"

    def test_unknown_field_dropped_across_all_categories(self, tmp_path):
        triage = _triage_dict(
            confirmed=[{**_confirmed(), "ghost": 1}],
            suspicious=[{**_suspicious(), "ghost": 2}],
            dismissed=[{**_dismissed(), "ghost": 3}],
            extra=[{**_extra(), "ghost": 4}],
        )
        result = run_triage_output(triage, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert len(result.suspicious) == 1
        assert len(result.dismissed) == 1
        assert len(result.extraReviewTargets) == 1

    def test_non_dict_items_are_skipped(self, tmp_path):
        # A junk (None / scalar) element in a list must be skipped, not splatted.
        triage = {
            "confirmedLeads": [None, _confirmed(detector="a", file="f.sol", reason="r"), 42],
            "suspicious": [],
            "dismissed": [],
            "extraReviewTargets": [],
            "notes": "",
        }
        result = run_triage_output(triage, output_dir=tmp_path)
        assert len(result.confirmedLeads) == 1
        assert result.confirmedLeads[0].detector == "a"


# ── build_review_queue_additions context folding ────────────────────────────


class TestBuildReviewQueueContext:
    """Regression: secondary leads in one file keep their context (nit #1851)."""

    def test_multiple_leads_same_file_fold_context(self):
        t = _triage_obj(
            confirmed=[
                _confirmed(file="src/V.sol", line=10, reason="reentrancy in withdraw"),
                _confirmed(file="src/V.sol", line=20, reason="missing access control"),
            ],
        )
        additions = build_review_queue_additions(t)
        # still one entry per file
        assert len(additions) == 1
        entry = additions[0]
        # entryPoint stays anchored at the first lead (backward compatible)
        assert entry["entryPoint"] == "src/V.sol:10"
        # but the second lead's context is preserved, not dropped
        assert "reentrancy in withdraw" in entry["reason"]
        assert "missing access control" in entry["reason"]
        assert "line 20" in entry["reason"]

    def test_single_lead_reason_unchanged(self):
        t = _triage_obj(
            confirmed=[_confirmed(file="src/V.sol", line=42, reason="only lead")],
        )
        additions = build_review_queue_additions(t)
        assert additions[0]["reason"] == "only lead"


# ── phase 3 synthesis persistence ──────────────────────────────────────────


class TestPhase3SynthesisArtifact:
    """Regression: the synthesis must land as phase3-synthesis.json (#2596)."""

    @staticmethod
    def _triage():
        return {
            "confirmedLeads": [
                _confirmed(detector="reent", file="src/V.sol", line=10,
                           reason="reentrancy in withdraw"),
            ],
            "suspicious": [_suspicious()],
            "dismissed": [],
            "extraReviewTargets": [],
            "notes": "",
        }

    def test_writes_phase3_synthesis_json(self, tmp_path):
        # run_phase3_synthesis only ever wrote raw/phase3-synthesis.txt, so the
        # phase3-synthesis.json that Phase 4 (4A.6 / 4B.4) loads never existed
        # and both fell back to the degraded raw-triage path. (#2596)
        result = run_phase3_synthesis(
            self._triage(), {}, {}, {}, {}, {}, {}, output_dir=tmp_path,
        )
        artifact = tmp_path / "phase3-synthesis.json"
        assert artifact.is_file()
        assert json.loads(artifact.read_text()) == result

    def test_artifact_carries_the_p4_consumed_keys(self, tmp_path):
        # Phase 4 reads reviewPriorityQueue / triageStats off the artifact —
        # an artifact missing them reads as "no leads" to the reviewer. (#2596)
        run_phase3_synthesis(
            self._triage(), {}, {}, {}, {}, {}, {}, output_dir=tmp_path,
        )
        data = json.loads((tmp_path / "phase3-synthesis.json").read_text())
        assert "reviewPriorityQueue" in data
        assert data["meta"]["triageStats"]["confirmedLeads"] == 1

    def test_creates_missing_output_dir(self, tmp_path):
        # The p3 directory may not exist yet when synthesis runs first. (#2596)
        p3 = tmp_path / "p3_automated_triage"
        run_phase3_synthesis(
            self._triage(), {}, {}, {}, {}, {}, {}, output_dir=p3,
        )
        assert (p3 / "phase3-synthesis.json").is_file()

    def test_raw_holds_a_digest_not_a_second_copy(self, tmp_path):
        # raw/ keeps a human digest of the synthesis, not a duplicate dump of
        # the artifact JSON that nobody reads. (#2596)
        run_phase3_synthesis(
            self._triage(), {}, {}, {}, {}, {}, {}, output_dir=tmp_path,
        )
        digest = tmp_path / "raw" / "phase3-synthesis-summary.txt"
        assert digest.is_file()
        text = digest.read_text()
        assert "confirmedLeads=1" in text
        assert "reviewPriorityQueue:" in text
        with pytest.raises(json.JSONDecodeError):
            json.loads(text)

    def test_no_output_dir_does_not_raise(self, tmp_path):
        # Graceful degradation: with no output_dir the synthesis still returns
        # its result instead of blowing up on a path write. (#2596)
        result = run_phase3_synthesis(
            self._triage(), {}, {}, {}, {}, {}, {}, output_dir=None,
        )
        assert isinstance(result, dict)
        assert not list(tmp_path.iterdir())
