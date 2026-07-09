"""Detector: unvalidated identity assignment (zero-address) (#736).

Assigning a caller-supplied value straight into an owner/admin/beneficiary/
recipient/treasury/guardian storage slot (``storage.owner.write(new_owner)``)
with no check against the zero identity lets a bad call permanently brick
privileged access (owner set to ``Identity::Address(Address::from(ZERO_B256))``)
or misroute funds (a payout recipient set to a zero ``ContractId``/``AssetId``).
We flag such a write when the enclosing function carries no zero/default check
on the assigned value.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "zero-address"

_IDENTITY_FIELD = r"owner|admin|beneficiary|recipient|treasury|guardian"
_IDENTITY_ASSIGN = re.compile(
    rf"storage\s*\.\s*(?P<field>{_IDENTITY_FIELD})\s*\.\s*write\s*\(\s*(?P<val>\w+)\s*\)",
    re.IGNORECASE,
)
_ZERO_CHECK = re.compile(
    r"ZERO_B256|is_zero\s*\(|non_zero|not_zero|Default::default\s*\(\)",
    re.IGNORECASE,
)
# Constructors/initializers commonly seed these fields with a validated
# deploy-time argument; skip them the way access-control's benign list does.
_BENIGN_FN = re.compile(r"^(new|default|init(ialize)?|constructor)", re.IGNORECASE)


class ZeroAddress:
    id = "sway.zero-address"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.impl_type.startswith("<"):
                continue  # predicate/script main(): no persistent storage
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
                    f"'{fn.name}' writes '{m.group('val')}' to "
                    f"storage.{m.group('field')} with no zero-identity check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = ZeroAddress()
register(DETECTOR)
