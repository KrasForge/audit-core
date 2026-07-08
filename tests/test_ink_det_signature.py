"""Detector test: signature-safety (#630)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.signature_safety import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["signature-safety"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "signature-safety"
    assert f.severity == "high"
    assert f.detector == "ink.signature-safety"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
