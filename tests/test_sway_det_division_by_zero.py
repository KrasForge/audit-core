"""Detector test: division-by-zero (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.division_by_zero import DETECTOR
from audit_core.sway.detectors import DetectorContext
from tests.sway_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.sw", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "sway.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_reward_per_stake_division():
    src = (
        "contract;\n\n"
        "abi Farm {\n    fn reward_rate(reward_amount: u64, total_stake: u64) -> u64;\n}\n\n"
        "impl Farm for Contract {\n"
        "    fn reward_rate(reward_amount: u64, total_stake: u64) -> u64 {\n"
        "        reward_amount / total_stake\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src))


def test_quiet_with_nonzero_guard():
    src = (
        "contract;\n\n"
        "abi Vault {\n    fn price_per_share(total_value: u64, total_shares: u64) -> u64;\n}\n\n"
        "impl Vault for Contract {\n"
        "    fn price_per_share(total_value: u64, total_shares: u64) -> u64 {\n"
        "        require(total_shares != 0, \"no shares\");\n"
        "        total_value / total_shares\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_on_constant_denominator():
    src = (
        "contract;\n\n"
        "abi Fees {\n    fn take_fee(amount: u64) -> u64;\n}\n\n"
        "impl Fees for Contract {\n"
        "    fn take_fee(amount: u64) -> u64 {\n"
        "        amount / FEE_DIVISOR\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []
