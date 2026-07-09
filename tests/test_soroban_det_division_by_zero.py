"""Detector test: division by an unguarded amount-like value (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.soroban.checks.division_by_zero import DETECTOR
from audit_core.soroban.detectors import DetectorContext
from tests.soroban_golden import GOLDEN

BAD = GOLDEN["division-by-zero"]["bad"]
GOOD = GOLDEN["division-by-zero"]["good"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_unguarded_amount_division() -> None:
    findings = DETECTOR.run(_ctx(BAD))
    assert len(findings) == 1
    f = findings[0]
    assert f.detector == "soroban.division-by-zero"
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert "total_shares" in f.message


def test_quiet_when_zero_guard_present() -> None:
    assert DETECTOR.run(_ctx(GOOD)) == []


def test_division_by_named_constant_not_flagged() -> None:
    src = """
#[contractimpl]
impl Splitter {
    pub fn split(env: Env, total_amount: i128) -> i128 {
        total_amount / FIXED_DIVISOR
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_division_without_amount_hint_not_flagged() -> None:
    src = """
#[contractimpl]
impl Indexer {
    pub fn slot(env: Env, idx: u32, page_size: u32) -> u32 {
        idx / page_size
    }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
