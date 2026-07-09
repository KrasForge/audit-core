"""Detector test: redeemer-datum-confusion (#741)."""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.redeemer_datum_confusion import DETECTOR
from audit_core.cardano.detectors import DetectorContext
from tests.cardano_golden import GOLDEN

_PAIR = GOLDEN["redeemer-datum-confusion"]


def _ctx(text: str) -> DetectorContext:
    return DetectorContext.from_sources(Path("."), [("main.ak", text)])


def test_flags_bad_fixture():
    findings = DETECTOR.run(_ctx(_PAIR["bad"]))
    assert findings, "detector did not flag its bad fixture"
    f = findings[0]
    assert f.category == "redeemer-datum-confusion"
    assert f.severity == "medium"
    assert f.detector == "cardano.redeemer-datum-confusion"


def test_quiet_on_good_fixture():
    assert DETECTOR.run(_ctx(_PAIR["good"])) == []


def test_quiet_when_typed_datum_used_instead_of_raw_data():
    src = """
use cardano/transaction.{Transaction, OutputReference}

pub type Datum {
  owner: ByteArray,
}

pub type Redeemer {
  Claim
}

validator claim {
  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, self: Transaction) {
    expect Some(d) = datum
    d.owner != #""
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_quiet_when_raw_param_unused():
    src = """
use cardano/transaction.{Transaction, OutputReference}

validator claim {
  spend(datum: Data, redeemer: Data, own_ref: OutputReference, self: Transaction) {
    True
  }
}
"""
    assert DETECTOR.run(_ctx(src)) == []


def test_flags_mint_handler_using_raw_redeemer():
    src = """
use cardano/transaction.{Transaction}
use cardano/assets.{PolicyId}

validator policy {
  mint(redeemer: Data, policy_id: PolicyId, self: Transaction) {
    redeemer == policy_id
  }
}
"""
    findings = DETECTOR.run(_ctx(src))
    assert findings
    assert findings[0].category == "redeemer-datum-confusion"
