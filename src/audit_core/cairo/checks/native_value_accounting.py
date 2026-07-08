"""Detector: native-asset value accounting (#588).

ETH / STRK (the fee token) and bridged assets move as ERC20 transfers on
Starknet. A function that pulls value *into* the contract
(``transfer_from(caller, get_contract_address(), amount)``) but records no
internal accounting for it leaves the funds unreconciled and, without a matching
credited balance, effectively trapped. This detector flags an inbound value
transfer with no accompanying state write.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "native-value-accounting"

_INBOUND = re.compile(
    r"transfer_from\s*\([^;]*get_contract_address\s*\(\s*\)"
    r"|transferFrom\s*\([^;]*get_contract_address"
)
_ACCOUNTING = re.compile(r"\.write\s*\(")


class NativeValueAccounting:
    id = "cairo.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _INBOUND.search(fn.body):
                continue
            if _ACCOUNTING.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' pulls ETH/STRK value into the contract without "
                    f"recording internal accounting; funds may be unreconciled/trapped"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = NativeValueAccounting()
register(DETECTOR)
