"""Detector test: mev-ordering (#590)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.mev_ordering import DETECTOR
from audit_core.cairo.detectors import DetectorContext
from tests.cairo_golden import GOLDEN

PAIR = GOLDEN["mev-ordering"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    assert all(f.category == "mev-ordering" for f in findings)
    assert all(f.severity in {"high", "medium", "low", "info"} for f in findings)


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(PAIR["good"])) == []


def test_detector_identity():
    assert DETECTOR.id == "cairo.mev-ordering"
    assert DETECTOR.category == "mev-ordering"
