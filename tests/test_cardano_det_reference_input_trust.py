"""Detector test: reference-input-trust (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.reference_input_trust import DETECTOR
from audit_core.cardano.detectors import DetectorContext
from tests.cardano_golden import GOLDEN

_PAIR = GOLDEN["reference-input-trust"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.ak", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "reference-input-trust"
    assert f.severity == "high"
    assert f.detector == "cardano.reference-input-trust"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_without_datum_access():
    # References reference_inputs but never reads a .datum off of it.
    src = """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    let count = list.length(self.reference_inputs)
    count > 0
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_beacon_check_absent_on_mint_purpose():
    src = """
use aiken/collection/list
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

pub type Redeemer {
  Sync
}

validator bridge {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    expect Some(ref_input) = list.find(self.reference_inputs, fn(_i) { True })
    let rate = ref_input.output.datum
    rate != #""
  }
}
"""
    assert DETECTOR.run(_ctx(src))


def test_quiet_when_policy_id_pinned():
    src = """
use aiken/collection/list
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  loan_amount: Int,
}

pub type Redeemer {
  Liquidate
}

validator lending {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(ref_input) =
      list.find(self.reference_inputs, fn(i) { quantity_of(i.output.value, policy_id, "oracle") > 0 })
    let price = ref_input.output.datum
    price != #""
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
