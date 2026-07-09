"""Detector test: precision-loss (issue #736 port of rust_wasm #732)."""

from __future__ import annotations

from pathlib import Path

from audit_core.stylus.checks.precision_loss import DETECTOR
from audit_core.stylus.detectors import DetectorContext
from tests.stylus_golden import GOLDEN

_PAIR = GOLDEN["precision-loss"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("lib.rs", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "precision-loss"
    assert f.severity == "medium"
    assert f.detector == "stylus.precision-loss"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_narrowing_cast_on_balance():
    assert DETECTOR.run(_ctx(
        "pub fn settle(&mut self, balance: u128) -> u32 {\n"
        "    balance as u32\n"
        "}\n"
    ))


def test_quiet_on_non_amount_cast():
    # `as usize` for indexing is common and not width-narrowing per this
    # detector's cast list; and the line carries no amount-hint word.
    assert DETECTOR.run(_ctx(
        "pub fn get(&self, idx: u128) -> u8 {\n"
        "    self.data[idx as usize]\n"
        "}\n"
    )) == []


def test_quiet_when_commented_out():
    assert DETECTOR.run(_ctx(
        "pub fn scale_down(&self, amount: u128) -> u64 {\n"
        "    // amount as u64\n"
        "    u64::try_from(amount).unwrap()\n"
        "}\n"
    )) == []
