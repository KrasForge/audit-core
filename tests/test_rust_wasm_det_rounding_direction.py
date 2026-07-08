"""Detector test: rounding-direction (#621)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.rounding_direction import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["rounding-direction"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "rounding-direction"
    assert f.severity == "medium"
    assert f.detector == "rust_wasm.rounding-direction"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
