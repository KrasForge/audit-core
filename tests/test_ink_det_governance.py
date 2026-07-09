"""Detector test: governance-flashloan (#638)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.governance_flashloan import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["governance-flashloan"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "governance-flashloan"
    assert f.severity == "high"
    assert f.detector == "ink.governance-flashloan"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
