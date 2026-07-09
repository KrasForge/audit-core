"""Detector test: precision loss via truncating cast (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.precision_loss import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["precision-loss"]["bad"]
GOOD = GOLDEN["precision-loss"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_truncating_cast_on_amount() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "soroban.precision-loss"
    assert f.category == "precision-loss"
    assert f.severity == "medium"
    assert "truncating" in f.message


def test_quiet_when_checked_try_into_used() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_cast_without_amount_hint_not_flagged() -> None:
    src = """
#[contractimpl]
impl Registry {
    pub fn narrow_id(env: Env, raw_id: u64) -> u32 {
        raw_id as u32
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_cast_guarded_by_try_from_on_same_line_not_flagged() -> None:
    src = """
#[contractimpl]
impl Payout {
    pub fn scale_down(env: Env, amount: i128) -> u64 {
        u64::try_from(amount as i128).expect("amount overflow")
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
