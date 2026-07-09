"""Detector test: arithmetic-precision (#603)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.arithmetic_precision import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["arithmetic-precision"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "arithmetic-precision"
    assert f.severity == "medium"
    assert f.detector == "ink.arithmetic-precision"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
