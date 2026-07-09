"""Detector: unvalidated identity assignment (zero-address) (#736, ports rust_wasm #732).

Distinct from ``input-validation`` (which watches any ``AccountId``
*parameter* stored into any field): this flags an assignment specifically
into a named privileged storage slot (owner/admin/beneficiary/recipient/
treasury/guardian) with no zero/default-AccountId check in the enclosing
message. Assigning a caller-supplied value straight into one of these slots
with no guard lets a single bad call permanently brick privileged access
(owner set to the zero AccountId) or misroute funds (payout recipient set to
the zero AccountId). ink!'s zero/default account is
``AccountId::from([0u8; 32])`` or ``Default::default()``.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "zero-address"

_IDENTITY_FIELD = r"owner|admin|beneficiary|recipient|treasury|guardian"
_IDENTITY_ASSIGN = re.compile(
    rf"self\.(?P<field>{_IDENTITY_FIELD})\s*=\s*(?P<val>\w+)\s*;",
    re.IGNORECASE,
)
_ZERO_CHECK = re.compile(
    r"AccountId::from\s*\(\s*\[\s*0|Default::default\s*\(\)|"
    r"is_zero|not_zero|non_zero|NonZero|ZERO_ADDRESS|zero_address",
    re.IGNORECASE,
)


class ZeroAddress:
    id = "ink.zero-address"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if "&mut self" not in (m.group("params") or ""):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                am = _IDENTITY_ASSIGN.search(body)
                if not am:
                    continue
                if _ZERO_CHECK.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"message '{m.group('name')}' assigns '{am.group('val')}' to "
                        f"self.{am.group('field')} with no zero/default-address check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = ZeroAddress()
register(DETECTOR)
