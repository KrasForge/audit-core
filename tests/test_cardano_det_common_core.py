"""Targeted tests for the Cardano detectors: per-detector severity/confidence
and edge-case assertions.

The parametrized ``test_cardano_fixtures`` harness already proves every
detector flags its golden ``bad`` and stays quiet on its golden ``good``;
these add finer-grained assertions (severity, confidence, context label,
specific edge cases) on top of that baseline.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cardano.checks.arithmetic_overflow import DETECTOR as ARITH
from audit_core.cardano.checks.dos_griefing import DETECTOR as DOS
from audit_core.cardano.checks.double_satisfaction import DETECTOR as DOUBLE_SAT
from audit_core.cardano.checks.input_validation import DETECTOR as INPUT_VAL
from audit_core.cardano.checks.missing_datum_check import DETECTOR as MISSING_DATUM
from audit_core.cardano.checks.missing_signer_check import DETECTOR as MISSING_SIGNER
from audit_core.cardano.checks.missing_value_check import DETECTOR as MISSING_VALUE
from audit_core.cardano.checks.oracle_datum_staleness import DETECTOR as ORACLE
from audit_core.cardano.checks.rounding_direction import DETECTOR as ROUNDING
from audit_core.cardano.checks.unbounded_datum import DETECTOR as UNBOUNDED_DATUM
from audit_core.cardano.checks.unbounded_validity_range import DETECTOR as UNBOUNDED_RANGE
from audit_core.cardano.checks.unchecked_mint import DETECTOR as UNCHECKED_MINT
from audit_core.cardano.checks.upgrade_authority import DETECTOR as UPGRADE
from audit_core.cardano.detectors import DetectorContext


def _spend_ctx(body: str, *, extra_types: str = "") -> DetectorContext:
    """Wrap a handler body in a minimal ``spend`` validator for the parser."""
    src = (
        "use cardano/transaction.{Transaction, OutputReference}\n\n"
        f"{extra_types}\n"
        "validator v {\n"
        "  spend(datum: Option<Datum>, redeemer: Redeemer, own_ref: OutputReference, "
        "self: Transaction) {\n"
        f"{body}\n"
        "  }\n"
        "}\n"
    )
    return DetectorContext.from_sources(Path("."), [("main.ak", src)])


def _mint_ctx(body: str) -> DetectorContext:
    src = (
        "use cardano/transaction.{Transaction}\n\n"
        "validator v {\n"
        "  mint(redeemer: Redeemer, policy_id: ByteArray, self: Transaction) {\n"
        f"{body}\n"
        "  }\n"
        "}\n"
    )
    return DetectorContext.from_sources(Path("."), [("main.ak", src)])


def _fn_ctx(body: str, params: str = "amount: Int") -> DetectorContext:
    src = f"fn f({params}) -> Int {{\n{body}\n}}\n"
    return DetectorContext.from_sources(Path("."), [("main.ak", src)])


def test_missing_value_check_severity() -> None:
    f = MISSING_VALUE.run(_spend_ctx("    expect Some(d) = datum\n    d.amount > 0"))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5
    assert f[0].context == "v.spend"


def test_missing_value_check_quiet_with_no_amount_hint() -> None:
    assert MISSING_VALUE.run(_spend_ctx("    expect Some(d) = datum\n    True")) == []


def test_double_satisfaction_confidence() -> None:
    f = DOUBLE_SAT.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    list.any(self.outputs, fn(o) { o.address == d.owner })"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.45


def test_double_satisfaction_quiet_with_input_count_guard() -> None:
    assert DOUBLE_SAT.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    let script_inputs = list.filter(self.inputs, fn(i) { i.output.address == d.owner })\n"
        "    expect list.length(script_inputs) == 1\n"
        "    list.any(self.outputs, fn(o) { o.address == d.owner })"
    )) == []


def test_missing_signer_check_flags_owner_without_signer_check() -> None:
    f = MISSING_SIGNER.run(_spend_ctx("    expect Some(d) = datum\n    expect d.owner != #\"\"\n    True"))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_missing_signer_check_quiet_with_no_principal_hint() -> None:
    assert MISSING_SIGNER.run(_spend_ctx("    expect Some(d) = datum\n    True")) == []


def test_unbounded_datum_flags_list_combinator_over_datum_field() -> None:
    f = UNBOUNDED_DATUM.run(_spend_ctx(
        "    expect Some(d) = datum\n    list.all(d.recipients, fn(r) { r.amount > 0 })"
    ))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_unbounded_datum_ignores_tx_context_iteration() -> None:
    # Iterating self.outputs (not a datum/redeemer field) is dos-griefing's
    # territory, not unbounded-datum's.
    assert UNBOUNDED_DATUM.run(_spend_ctx(
        "    expect Some(d) = datum\n    list.all(self.outputs, fn(o) { o.value > 0 })"
    )) == []


def test_unchecked_mint_flags_bare_true() -> None:
    f = UNCHECKED_MINT.run(_mint_ctx("    True"))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5
    assert f[0].context == "v.mint"


def test_unchecked_mint_quiet_with_token_scrutiny() -> None:
    assert UNCHECKED_MINT.run(_mint_ctx(
        "    let minted = assets.tokens(self.mint, policy_id)\n"
        "    dict.size(minted) == 1"
    )) == []


def test_arithmetic_overflow_flags_bare_subtraction() -> None:
    f = ARITH.run(_fn_ctx("  balance - amount", params="balance: Int, amount: Int"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_arithmetic_overflow_quiet_with_bound_guard() -> None:
    assert ARITH.run(_fn_ctx(
        "  expect amount <= balance\n  balance - amount",
        params="balance: Int, amount: Int",
    )) == []


def test_input_validation_flags_unvalidated_amount() -> None:
    f = INPUT_VAL.run(_fn_ctx("  amount * 2"))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_input_validation_quiet_with_expect_guard() -> None:
    assert INPUT_VAL.run(_fn_ctx("  expect amount > 0\n  amount * 2")) == []


def test_rounding_direction_flags_amount_division() -> None:
    f = ROUNDING.run(_fn_ctx(
        "  shares * total / supply", params="shares: Int, total: Int, supply: Int"
    ))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_rounding_direction_quiet_with_mul_div() -> None:
    assert ROUNDING.run(_fn_ctx(
        "  mul_div(shares, total, supply)", params="shares: Int, total: Int, supply: Int"
    )) == []


def test_oracle_staleness_flags_price_read() -> None:
    f = ORACLE.run(_spend_ctx(
        "    expect Some(oracle_datum) = find_oracle_datum(self.reference_inputs)\n"
        "    oracle_datum.price > 0"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.5


def test_oracle_staleness_quiet_with_validity_range_check() -> None:
    assert ORACLE.run(_spend_ctx(
        "    expect Some(oracle_datum) = find_oracle_datum(self.reference_inputs)\n"
        "    let fresh = oracle_datum.updated_at > interval_start(self.validity_range)\n"
        "    fresh && oracle_datum.price > 0"
    )) == []


def test_upgrade_authority_flags_swap_without_signer() -> None:
    f = UPGRADE.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    expect UpdateAdmin(new_admin_credential) = redeemer\n"
        "    d.admin_credential != new_admin_credential"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.55


def test_upgrade_authority_quiet_with_signer_check() -> None:
    assert UPGRADE.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    expect UpdateAdmin(new_admin_credential) = redeemer\n"
        "    must_be_signed_by(self, d.admin_credential)"
    )) == []


def test_unbounded_validity_range_flags_unread_deadline() -> None:
    f = UNBOUNDED_RANGE.run(_spend_ctx(
        "    expect Some(d) = datum\n    d.deadline > 0"
    ))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.45


def test_unbounded_validity_range_quiet_when_checked() -> None:
    assert UNBOUNDED_RANGE.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    interval_start(self.validity_range) >= d.deadline"
    )) == []


def test_missing_datum_check_flags_value_only_check() -> None:
    f = MISSING_DATUM.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    list.any(self.outputs, fn(o) { o.value == d.expected_value })"
    ))
    assert f and f[0].severity == "high" and f[0].confidence == 0.45


def test_missing_datum_check_quiet_when_datum_inspected() -> None:
    assert MISSING_DATUM.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    expect Some(out) = list.find(self.outputs, fn(o) { o.value == d.expected_value })\n"
        "    expect InlineDatum(next_datum) = out.datum\n"
        "    next_datum == d"
    )) == []


def test_dos_griefing_flags_unbounded_tx_iteration() -> None:
    f = DOS.run(_spend_ctx(
        "    expect Some(d) = datum\n    list.all(self.outputs, fn(o) { o.value > 0 })"
    ))
    assert f and f[0].severity == "medium" and f[0].confidence == 0.4


def test_dos_griefing_quiet_with_length_bound() -> None:
    assert DOS.run(_spend_ctx(
        "    expect Some(d) = datum\n"
        "    expect list.length(self.outputs) <= 10\n"
        "    list.all(self.outputs, fn(o) { o.value > 0 })"
    )) == []
