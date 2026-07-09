"""Detector test: arithmetic-overflow (#605)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.arithmetic import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["arithmetic-overflow"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "arithmetic-overflow"
    assert f.severity == "medium"
    assert f.detector == "rust_wasm.arithmetic-overflow"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []
