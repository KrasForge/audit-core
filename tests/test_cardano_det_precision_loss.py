"""Detector test: precision-loss (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.precision_loss import DETECTOR
from audit_core.cardano.detectors import DetectorContext
from tests.cardano_golden import GOLDEN

_PAIR = GOLDEN["precision-loss"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.ak", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "precision-loss"
    assert f.severity == "medium"
    assert f.detector == "cardano.precision-loss"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_when_mul_div_helper_used():
    src = """
fn compute_share(amount: Int, total: Int, rate: Int) -> Int {
  mul_div(amount, rate, total)
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_on_non_amount_operands():
    src = """
fn ratio(x: Int, y: Int, z: Int) -> Int {
  x / y * z
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_divide_before_multiply_in_validator_handler():
    src = """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  total_deposit: Int,
}

pub type Redeemer {
  Claim
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    let payout = d.total_deposit / 100 * 97
    payout > 0
  }
}
"""
    findings = DETECTOR.run(_ctx(src))
    assert findings
    assert findings[0].category == "precision-loss"
