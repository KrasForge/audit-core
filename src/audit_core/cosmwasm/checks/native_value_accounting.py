"""Detector: native-asset (funds) value accounting (#606).

Complementary to ``funds-accounting`` (unchecked ``BankMsg`` payout): on the
*receive* side, ``info.funds`` is attacker-controlled — a deposit handler that
reads ``info.funds`` (e.g. ``info.funds[0].amount``) and credits it without
reconciling the denom and amount (``must_pay`` / ``one_coin`` / an explicit
``denom`` check) will credit the wrong denom or panic on empty funds. This
detector flags a handler that consumes ``info.funds`` with no denom/amount
reconciliation.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "native-value-accounting"

_FUNDS = re.compile(r"info\.funds")
_RECON = re.compile(
    r"must_pay|may_pay|one_coin|two_coins|nonpayable|\.denom\b|"
    r"cw_utils::may_pay|assert_funds|check_funds"
)


class NativeValueAccounting:
    id = "cosmwasm.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not _FUNDS.search(body):
                    continue
                if _RECON.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.4,
                    message=(
                        f"'{name}' consumes info.funds with no denom/amount "
                        f"reconciliation (must_pay / one_coin); wrong denom or "
                        f"trapped funds"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = NativeValueAccounting()
register(DETECTOR)
