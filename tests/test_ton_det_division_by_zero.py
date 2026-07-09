"""Detector test: division-by-zero (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ton.checks.division_by_zero import DETECTOR
from audit_core.ton.detectors import DetectorContext
from tests.ton_golden import GOLDEN

_PAIR = GOLDEN["division-by-zero"]


def _ctx(text: str, name: str = "main.fc") -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [(name, text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "division-by-zero"
    assert f.severity == "medium"
    assert f.detector == "ton.division-by-zero"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_when_denominator_is_named_constant():
    src = """
int scale_amount(int amount) {
    return amount / SCALE_FACTOR;
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_on_non_amount_division():
    src = """
int average(int x, int n) {
    return x / n;
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_share_division_with_no_guard():
    src = """
int redeem(int total_assets, int total_shares) {
    return total_assets / total_shares;
}
"""
    assert DETECTOR.run(_ctx(src))
