"""Detector test: missing-value-conservation (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.missing_value_conservation import DETECTOR
from audit_core.cardano.detectors import DetectorContext
from tests.cardano_golden import GOLDEN

_PAIR = GOLDEN["missing-value-conservation"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.ak", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "missing-value-conservation"
    assert f.severity == "high"
    assert f.detector == "cardano.missing-value-conservation"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_when_missing_value_check_already_owns_the_gap():
    # No self.outputs reference at all: missing-value-check's territory, not ours.
    src = """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  amount: Int,
}

pub type Redeemer {
  Claim
}

validator vault {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    d.amount > 0
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_mint_handler_with_no_quantity_check():
    src = """
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

pub type Redeemer {
  MintTokens
}

validator bridge {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    let minted = assets.tokens(self.mint, policy_id)
    let amount = 1
    amount > 0
  }
}
"""
    findings = DETECTOR.run(_ctx(src))
    assert findings
    assert findings[0].category == "missing-value-conservation"


def test_quiet_when_mint_quantity_is_checked():
    src = """
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

pub type Redeemer {
  MintTokens
}

validator bridge {
  mint(redeemer: Redeemer, policy_id: PolicyId, self: Transaction) {
    let amount = value.quantity_of(self.mint, policy_id, "token")
    amount > 0
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []
