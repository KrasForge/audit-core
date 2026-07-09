"""Detector test: native-value-accounting (#588)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.native_value_accounting import DETECTOR
from audit_core.cairo.detectors import DetectorContext
from tests.cairo_golden import GOLDEN

PAIR = GOLDEN["native-value-accounting"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "native-value-accounting" for f in findings)
    assert all(f.severity in {"high", "medium", "low", "info"} for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(PAIR["good"])) == []


def test_detector_identity():
    assert DETECTOR.id == "cairo.native-value-accounting"
    assert DETECTOR.category == "native-value-accounting"
