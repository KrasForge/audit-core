"""Detector test: precision-loss (#736)."""

from __future__ import annotations

from pathlib import Path

from audit_core.sway.checks.precision_loss import DETECTOR
from audit_core.sway.detectors import DetectorContext
from tests.sway_golden import GOLDEN

_PAIR = GOLDEN["precision-loss"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.sw", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "precision-loss"
    assert f.severity == "medium"
    assert f.detector == "sway.precision-loss"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_narrowing_cast_on_deposit():
    src = (
        "contract;\n\n"
        "abi Vault {\n    fn record(deposit: u256) -> u64;\n}\n\n"
        "impl Vault for Contract {\n"
        "    fn record(deposit: u256) -> u64 {\n"
        "        deposit as u64\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src))


def test_quiet_on_non_amount_cast():
    # No amount-hint word on the cast line.
    src = (
        "contract;\n\n"
        "abi Registry {\n    fn get(idx: u64) -> u64;\n}\n\n"
        "impl Registry for Contract {\n"
        "    fn get(idx: u64) -> u64 {\n"
        "        idx as u64\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_with_bounds_guard_immediately_before_cast():
    src = (
        "contract;\n\n"
        "abi Vault {\n    fn scale(amount: u64) -> u32;\n}\n\n"
        "impl Vault for Contract {\n"
        "    fn scale(amount: u64) -> u32 {\n"
        "        require(amount <= 4294967295, \"overflow\");\n"
        "        amount as u32\n"
        "    }\n"
        "}\n"
    )
    assert DETECTOR.run(_ctx(src)) == []
