"""Detector test: division-by-zero (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ink.checks.division_by_zero import DETECTOR
from audit_core.ink.detectors import DetectorContext
from tests.ink_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "ink.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_reward_rate_division():
    findings = DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn reward_rate(&self, reward_amount: Balance, total_stake: Balance) -> Balance {\n"
        "    reward_amount / total_stake\n"
        "}\n"
    ))
    assert findings, "detector did not flag reward_amount / total_stake"


def test_quiet_with_checked_div():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn price_per_share(&self, total_value: Balance, total_shares: Balance) -> Balance {\n"
        "    total_value.checked_div(total_shares).unwrap_or(0)\n"
        "}\n"
    )) == []


def test_quiet_on_constant_denominator():
    assert DETECTOR.run(_ctx(
        "#[ink(message)]\n"
        "pub fn take_fee(&self, amount: Balance) -> Balance {\n"
        "    amount / FEE_DIVISOR\n"
        "}\n"
    )) == []
