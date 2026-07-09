"""Detector test: precision-loss (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.ton.checks.precision_loss import DETECTOR
from audit_core.ton.detectors import DetectorContext
from tests.ton_golden import GOLDEN

_PAIR = GOLDEN["precision-loss"]


def _ctx(text: str, name: str = "main.fc") -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [(name, text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "precision-loss"
    assert f.severity == "medium"
    assert f.detector == "ton.precision-loss"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_flags_narrow_load_uint_on_amount():
    src = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int amount = in_msg_body~load_uint(32);
    save_data(amount);
}
"""
    assert DETECTOR.run(_ctx(src))


def test_flags_tact_narrow_serialization_width():
    src = """
contract Vault {
    balance: Int as uint16;
}
"""
    findings = DETECTOR.run(_ctx(src, "main.tact"))
    assert findings
    assert findings[0].category == "precision-loss"


def test_quiet_when_using_coins_type():
    src = """
contract Vault {
    balance: Int as coins;
}
"""
    assert DETECTOR.run(_ctx(src, "main.tact")) == []


def test_quiet_on_non_amount_narrow_field():
    src = """
() recv_internal(int my_balance, int msg_value, cell in_msg_full, slice in_msg_body) impure {
    int op = in_msg_body~load_uint(32);
    save_data(op);
}
"""
    assert DETECTOR.run(_ctx(src)) == []
