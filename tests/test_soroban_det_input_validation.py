"""Detector test: input validation of external amounts (#684)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.input_validation import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["input-validation"]["bad"]
GOOD = GOLDEN["input-validation"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unvalidated_amount() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.category == "input-validation"
    assert f.severity == "low"
    assert "amount" in f.message


def test_quiet_when_amount_validated() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_no_amount_argument_is_quiet() -> None:
    plain = """
#[contractimpl]
impl Bank {
    pub fn whoami(env: Env, to: Address) -> Address { to }
}
"""
    assert DETECTOR.run(_ctx(plain)) == []
