"""Detector test: native-value-accounting (#636)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.native_value_accounting import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["native-value-accounting"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "native-value-accounting"
    assert f.severity == "medium"
    assert f.detector == "ink.native-value-accounting"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
