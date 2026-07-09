"""Detector test: token-compatibility (#579)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.token_compatibility import DETECTOR
from audit_core.cairo.detectors import DetectorContext
from tests.cairo_golden import GOLDEN

PAIR = GOLDEN["token-compatibility"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "token-compatibility" for f in findings)
    assert all(f.severity in {"high", "medium", "low", "info"} for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(PAIR["good"])) == []


def test_detector_identity():
    assert DETECTOR.id == "cairo.token-compatibility"
    assert DETECTOR.category == "token-compatibility"
