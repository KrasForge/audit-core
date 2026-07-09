"""Detector test: unchecked-return (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ton.checks.unchecked_return import DETECTOR
from audit_core.ton.detectors import DetectorContext
from tests.ton_golden import GOLDEN

_PAIR = GOLDEN["unchecked-return"]


def _ctx(text: str, name: str = "main.fc") -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [(name, text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "unchecked-return"
    assert f.severity == "medium"
    assert f.detector == "ton.unchecked-return"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_explicitly_discarded_flag():
    src = """
int wallet_of(cell wallets, int owner) {
    (int addr, _) = wallets.udict_get?(256, owner);
    return addr;
}
"""
    assert DETECTOR.run(_ctx(src))


def test_quiet_when_flag_is_checked_via_throw_if():
    src = """
int wallet_of(cell wallets, int owner) {
    (int addr, int found) = wallets.udict_get?(256, owner);
    throw_if(404, ~ found);
    return addr;
}
"""
    assert DETECTOR.run(_ctx(src)) == []
