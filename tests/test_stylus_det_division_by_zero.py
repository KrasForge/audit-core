"""Detector test: division-by-zero (issue #736 port of rust_wasm #732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.stylus.checks.division_by_zero import DETECTOR
from audit_core.stylus.detectors import DetectorContext
from tests.stylus_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def _wrap(body: str) -> str:
    return (
        "use stylus_sdk::{prelude::*, alloy_primitives::U256};\n"
        "#[storage]\n#[entrypoint]\npub struct Vault {\n"
        "    total_shares: StorageU256,\n}\n"
        "#[public]\nimpl Vault {\n"
        f"{body}\n"
        "}\n"
    )


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "stylus.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_reward_per_stake_division():
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn reward_rate(&self, reward_amount: U256, total_stake: U256) -> U256 {\n"
        "        reward_amount / total_stake\n"
        "    }"
    )))


def test_quiet_with_checked_div():
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn price_per_share(&self, total_value: U256, total_shares: U256) -> U256 {\n"
        "        total_value.checked_div(total_shares).unwrap_or(U256::ZERO)\n"
        "    }"
    ))) == []


def test_quiet_on_constant_denominator():
    assert DETECTOR.run(_ctx(_wrap(
        "    pub fn take_fee(&self, amount: U256) -> U256 {\n"
        "        amount / FEE_DIVISOR\n"
        "    }"
    ))) == []
