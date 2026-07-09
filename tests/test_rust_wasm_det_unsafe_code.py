"""Detector test: unsafe-code (#732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.unsafe_code import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["unsafe-code"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "unsafe-code"
    assert f.severity == "medium"
    assert f.detector == "rust_wasm.unsafe-code"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_transmute_without_comment():
    assert DETECTOR.run(_ctx(
        "pub fn cast(x: u32) -> f32 {\n"
        "    unsafe {\n"
        "        std::mem::transmute(x)\n"
        "    }\n"
        "}\n"
    ))


def test_quiet_with_doc_style_safety_comment():
    assert DETECTOR.run(_ctx(
        "pub fn cast(x: u32) -> f32 {\n"
        "    //! SAFETY: bit patterns are always valid f32 values.\n"
        "    unsafe {\n"
        "        std::mem::transmute(x)\n"
        "    }\n"
        "}\n"
    )) == []


def test_flags_each_undocumented_block_independently():
    findings = DETECTOR.run(_ctx(
        "pub fn a() { unsafe { raw_a() } }\n"
        "pub fn b() {\n"
        "    // SAFETY: b's invariant holds.\n"
        "    unsafe { raw_b() }\n"
        "}\n"
    ))
    assert len(findings) == 1
