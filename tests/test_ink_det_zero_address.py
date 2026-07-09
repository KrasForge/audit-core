"""Detector test: zero-address (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.zero_address import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["zero-address"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "zero-address"
    assert f.severity == "high"
    assert f.detector == "ink.zero-address"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_treasury_assignment_with_default():
    findings = DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn set_treasury(&mut self, new_treasury: AccountId) {\n"
        "    self.treasury = new_treasury;\n"
        "}\n"
    ))
    assert findings, "detector did not flag unguarded treasury assignment"
    assert "treasury" in findings[0].message


def test_quiet_with_default_default_check():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn set_beneficiary(&mut self, new_beneficiary: AccountId) {\n"
        "    assert!(new_beneficiary != Default::default(), \"zero address\");\n"
        "    self.beneficiary = new_beneficiary;\n"
        "}\n"
    )) == []


def test_quiet_on_non_privileged_field():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn set_note(&mut self, who: AccountId) {\n"
        "    self.last_caller = who;\n"
        "}\n"
    )) == []
