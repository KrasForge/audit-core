"""Detector: unvalidated identity assignment (zero-address) (#732).

Generalises CosmWasm's ``unchecked-address`` check beyond bech32 validation:
assigning a caller-supplied value straight into an owner/admin/beneficiary/
recipient/treasury/guardian storage slot with no non-zero/non-default check
lets a bad call permanently brick privileged access (owner set to the zero
address) or misroute funds (payout recipient set to the zero address). We
flag such an assignment when the enclosing function carries no zero/default
check on the assigned value.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "zero-address"

_IDENTITY_FIELD = r"owner|admin|beneficiary|recipient|treasury|guardian"
_IDENTITY_ASSIGN = re.compile(
    rf"self\.(?P<field>{_IDENTITY_FIELD})\s*=\s*(?P<val>\w+)\s*;",
    re.IGNORECASE,
)
_ZERO_CHECK = re.compile(
    r"is_zero|not_zero|non_zero|NonZero|"
    r"!=\s*(?:Address::zero\(\)|ZERO_ADDRESS|AccountId::from\(\[0|"
    r"Default::default\(\))",
    re.IGNORECASE,
)
# Constructors/initializers commonly seed these fields with a validated
# deploy-time argument; skip them the way access-control's benign list does.
_BENIGN_FN = re.compile(r"^(new|default|init(ialize)?)", re.IGNORECASE)


class ZeroAddress:
    id = "rust_wasm.zero-address"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if _BENIGN_FN.match(fn.name):
                continue
            m = _IDENTITY_ASSIGN.search(fn.body)
            if not m:
                continue
            if _ZERO_CHECK.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"'{fn.name}' assigns '{m.group('val')}' to "
                    f"self.{m.group('field')} with no zero/default-address "
                    f"check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = ZeroAddress()
register(DETECTOR)
