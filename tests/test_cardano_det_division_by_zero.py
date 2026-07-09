"""Detector test: division-by-zero (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.division_by_zero import DETECTOR
from audit_core.cardano.detectors import DetectorContext
from tests.cardano_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.ak", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "cardano.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_when_denominator_is_named_constant():
    src = """
fn scale_amount(amount: Int) -> Int {
  amount / SCALE_FACTOR
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_on_non_amount_division():
    src = """
fn average(x: Int, n: Int) -> Int {
  x / n
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_share_division_with_no_guard():
    src = """
fn redeem(total_assets: Int, total_shares: Int) -> Int {
  total_assets / total_shares
}
"""
    assert DETECTOR.run(_ctx(src))
