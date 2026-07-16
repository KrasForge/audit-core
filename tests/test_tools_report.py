"""Tests for the external-tool availability report (`tools` / `doctor`)."""

from __future__ import annotations

from unittest.mock import patch

from audit_core.tools_report import (
    PHASE_LABELS,
    TOOLS,
    format_report,
    probe_tools,
    report_dict,
)


class TestRegistry:
    def test_nonempty(self):
        assert len(TOOLS) > 30

    def test_binaries_unique(self):
        binaries = [t.binary for t in TOOLS]
        assert len(binaries) == len(set(binaries))

    def test_names_unique(self):
        names = [t.name for t in TOOLS]
        assert len(names) == len(set(names))

    def test_phases_are_known(self):
        for t in TOOLS:
            assert t.phases  # at least one phase
            for p in t.phases:
                assert p in PHASE_LABELS

    def test_slither_present(self):
        slither = next(t for t in TOOLS if t.binary == "slither")
        assert slither.category == "Static analysis"
        assert "p3" in slither.phases

    def test_load_bearing_tools_carry_install_hints(self):
        # The static-analysis / fuzzing / formal workhorses must tell the
        # pre-flight how to install them when they are missing.
        for binary in ("slither", "myth", "semgrep", "forge", "echidna",
                       "medusa", "halmos"):
            t = next(t for t in TOOLS if t.binary == binary)
            assert t.install, f"{binary} is missing an install hint"


class TestProbe:
    def test_all_available(self):
        with patch("audit_core.tools_report.which", return_value=True):
            results = probe_tools()
        assert all(r["available"] for r in results)
        assert len(results) == len(TOOLS)

    def test_none_available(self):
        with patch("audit_core.tools_report.which", return_value=False):
            results = probe_tools()
        assert not any(r["available"] for r in results)

    def test_record_shape(self):
        with patch("audit_core.tools_report.which", return_value=False):
            r = probe_tools()[0]
        assert set(r) == {"name", "binary", "category", "phases", "available", "install"}


class TestReportDict:
    def test_counts(self):
        with patch("audit_core.tools_report.which", return_value=True):
            d = report_dict()
        assert d["available"] == d["total"] == len(TOOLS)
        assert d["phaseSummary"]  # non-empty
        # every phase-summary row has available == total when all installed
        assert all(s["available"] == s["total"] for s in d["phaseSummary"])

    def test_phase_summary_ordered(self):
        with patch("audit_core.tools_report.which", return_value=False):
            d = report_dict()
        phases = [s["phase"] for s in d["phaseSummary"]]
        assert phases == sorted(phases)  # p0 < p1 < ... preserves pipeline order


class TestFormatReport:
    def test_contains_marks_and_summary(self):
        # slither present, everything else absent
        def fake_which(binary: str) -> bool:
            return binary == "slither"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            text = format_report()
        assert "✓ Slither" in text
        assert "✗" in text
        assert "Per-phase availability:" in text
        assert "external tools installed" in text

    def test_missing_tool_shows_install_hint(self):
        # Mythril absent → its install hint is surfaced; nothing installed for
        # slither present means its hint is not shown.
        def fake_which(binary: str) -> bool:
            return binary == "slither"

        with patch("audit_core.tools_report.which", side_effect=fake_which):
            text = format_report()
        assert "→ install: pipx install mythril" in text
