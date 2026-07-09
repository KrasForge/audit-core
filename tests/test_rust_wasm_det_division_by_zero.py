"""Detector test: division-by-zero (#732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.checks.division_by_zero import DETECTOR
from audit_core.rust_wasm.detectors import DetectorContext
from tests.rust_wasm_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "rust_wasm.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_reward_per_stake_division():
    assert DETECTOR.run(_ctx(
        "pub fn reward_rate(&self, reward_amount: u128, total_stake: u128) -> u128 {\n"
        "    reward_amount / total_stake\n"
        "}\n"
    ))


def test_quiet_with_checked_div():
    assert DETECTOR.run(_ctx(
        "pub fn price_per_share(&self, total_value: u128, total_shares: u128) -> u128 {\n"
        "    total_value.checked_div(total_shares).unwrap_or(0)\n"
        "}\n"
    )) == []


def test_quiet_on_constant_denominator():
    assert DETECTOR.run(_ctx(
        "pub fn take_fee(&self, amount: u128) -> u128 {\n"
        "    amount / FEE_DIVISOR\n"
        "}\n"
    )) == []
