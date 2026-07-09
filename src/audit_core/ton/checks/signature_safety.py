"""Detector: signature safety.

A signature verified without binding a nonce, domain, or deadline can be
replayed. TON's stdlib exposes `check_signature`/`check_data_signature` in
FunC and `checkSignature`/`checkDataSignature` in Tact. We flag signature
verification with no replay/domain binding in the same function.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"\bcheck_signature\s*\(|\bcheck_data_signature\s*\(|"
    r"\bcheckSignature\s*\(|\bcheckDataSignature\s*\("
)
_BINDING = re.compile(
    r"\bnonce\b|\bseqno\b|\bdomain\b|domain_separator|chain_id|\bdeadline\b|"
    r"\breplay\b|used_signatures|consumed",
    re.IGNORECASE,
)


class SignatureSafety:
    id = "ton.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.params + "\n" + fn.body
            if not _SIG_VERIFY.search(fn.body):
                continue
            if _BINDING.search(hay):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' verifies a signature without nonce/domain/"
                    f"deadline binding (replay risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
