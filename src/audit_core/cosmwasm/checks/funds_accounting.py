"""Detector: funds / BankMsg accounting errors.

A handler that sends a ``BankMsg`` must bound the amount by what the contract
actually holds or received; paying out a caller-specified amount with no
validation lets an attacker drain the contract. Likewise, funds attached in
``info.funds`` must be validated (``must_pay`` / an explicit check) before they
are relied on. This detector flags a ``BankMsg::Send`` in a handler that does no
amount/funds validation.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "funds-accounting"

_FN = re.compile(r"pub\s+fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)[^{]*\{")
_BANK_SEND = re.compile(r"BankMsg::Send\b")
_VALIDATED = re.compile(
    r"must_pay|one_coin|ensure!|ensure_eq!|assert|checked_sub|<=|>=|"
    r"\.amount\b.*(?:>=|<=)|balance|verify_funds"
)


def _body_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


class FundsAccounting:
    id = "cosmwasm.funds-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                if not _BANK_SEND.search(body):
                    continue
                if _VALIDATED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"'{m.group('name')}' sends a BankMsg with no amount/funds "
                        f"validation; the payout may exceed the contract's balance"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    handler=m.group("name"),
                ))
        return findings


DETECTOR = FundsAccounting()
register(DETECTOR)
