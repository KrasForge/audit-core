"""Detector test: zero-address (#732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.zero_address import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["zero-address"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "zero-address"
    assert f.severity == "high"
    assert f.detector == "rust_wasm.zero-address"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_recipient_assignment():
    findings = DETECTOR.run(_ctx(
        "pub fn set_recipient(&mut self, new_recipient: Address) {\n"
        "    require(self.caller() == self.admin, \"unauthorized\");\n"
        "    self.recipient = new_recipient;\n"
        "}\n"
    ))
    assert findings
    assert "recipient" in findings[0].message


def test_quiet_on_constructor():
    # `new`/`init`/`default` seed fields with a deploy-time argument; skip.
    assert DETECTOR.run(_ctx(
        "pub fn new(admin: Address) -> Self {\n"
        "    Self { admin }\n"
        "}\n"
    )) == []
    assert DETECTOR.run(_ctx(
        "pub fn initialize(&mut self, admin: Address) {\n"
        "    self.admin = admin;\n"
        "}\n"
    )) == []


def test_quiet_when_is_zero_guard_present():
    assert DETECTOR.run(_ctx(
        "pub fn set_treasury(&mut self, new_treasury: Address) {\n"
        "    require(!new_treasury.is_zero(), \"zero address\");\n"
        "    self.treasury = new_treasury;\n"
        "}\n"
    )) == []
