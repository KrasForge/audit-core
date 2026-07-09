"""Detector test: storage-growth (#732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.storage_growth import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["storage-growth"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "storage-growth"
    assert f.severity == "medium"
    assert f.detector == "rust_wasm.storage-growth"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_on_private_fn():
    # Non-exported growth is not directly caller-triggerable.
    assert DETECTOR.run(_ctx(
        "fn register(&mut self, entry: Address) {\n"
        "    self.entries.push(entry);\n"
        "}\n"
    )) == []


def test_flags_multiple_pub_pushes():
    findings = DETECTOR.run(_ctx(
        "pub fn add_a(&mut self, x: Address) {\n"
        "    self.list_a.push(x);\n"
        "}\n"
        "pub fn add_b(&mut self, x: Address) {\n"
        "    self.list_b.push(x);\n"
        "}\n"
    ))
    assert len(findings) == 2


def test_quiet_when_capacity_asserted():
    assert DETECTOR.run(_ctx(
        "pub fn register(&mut self, entry: Address) {\n"
        "    assert!(self.entries.len() < CAP, \"full\");\n"
        "    self.entries.push(entry);\n"
        "}\n"
    )) == []
