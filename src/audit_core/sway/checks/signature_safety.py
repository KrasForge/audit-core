"""Detector: signature safety.

A signature verified without binding a nonce, domain, chain id, or deadline can
be replayed (or, for malleable schemes, forged into a second valid form). We
flag signature recovery/verification with no replay/domain binding in the same
method. A predicate's ``tx_id()`` (the hash of the transaction being
evaluated) also counts as a binding: predicates are stateless and carry no
storage to check a nonce against, but a signature verified over ``tx_id()``
is inherently scoped to one transaction and cannot be replayed against a
different one.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"\bec_recover(?:_address|_evm_address)?\s*\(|verify_signature|check_sig",
    re.IGNORECASE,
)
_BINDING = re.compile(
    r"\bnonce\b|\bdomain\b|domain_separator|chain_id|\bdeadline\b|\breplay\b|"
    r"used_signatures|consumed|\btx_id\b",
    re.IGNORECASE,
)


class SignatureSafety:
    id = "sway.signature-safety"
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
                    f"'{fn.name}' recovers/verifies a signature without nonce/"
                    f"domain/deadline binding (replay risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
