"""Detector test: felt252 over/underflow and unsafe casts (#83)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cairo.checks.felt_overflow import DETECTOR
from audit_core.cairo.detectors import DetectorContext

BAD_ARITH = '''
fn add(a: felt252, b: felt252) -> felt252 {
    a + b
}
'''

BAD_CAST = '''
fn shrink(x: felt252) -> u8 {
    x.try_into().unwrap()
}
'''

GOOD_U256 = '''
fn add(a: u256, b: u256) -> u256 {
    a + b
}
'''


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("c.cairo", text)], "cairo1")


def test_flags_felt_arithmetic():
    findings = DETECTOR.run(_ctx(BAD_ARITH))
    assert any("felt252" in f.message for f in findings)
    assert findings[0].category == "felt-overflow"


def test_flags_unsafe_cast():
    findings = DETECTOR.run(_ctx(BAD_CAST))
    assert any("try_into" in f.message for f in findings)


def test_quiet_on_u256():
    assert DETECTOR.run(_ctx(GOOD_U256)) == []


def test_detect_command_writes_findings(tmp_path, monkeypatch):
    import json
    import sys

    from audit_core.cli import main

    pkg = tmp_path / "src"
    pkg.mkdir()
    (pkg / "c.cairo").write_text(BAD_ARITH)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "cairo-detect", str(tmp_path), "--output-dir", str(out)],
    )
    main()
    data = json.loads((out / "cairo" / "findings.json").read_text())
    assert data["counts"]["medium"] >= 1
    assert "cairo.felt-overflow" in data["detectorsRun"]
