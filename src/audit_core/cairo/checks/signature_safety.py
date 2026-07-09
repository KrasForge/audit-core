"""Detector: signature safety (#576).

Complements ``l1l2-message-replay`` for in-contract signature checks. A function
that verifies an ECDSA signature (``check_ecdsa_signature`` /
``is_valid_signature``) over a message that binds neither a nonce nor a domain /
chain-id can be replayed (same signature reused, or replayed on another
chain/contract). This detector flags a signature verification whose function
carries no nonce or domain-separation material.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"(?i)check_ecdsa_signature|is_valid_signature|verify_ecdsa|recover_"
)
_DOMAIN_NONCE = re.compile(
    r"(?i)\bnonce\b|chain_id|domain|DOMAIN_SEPARATOR|used_signature|invalidate"
)


class SignatureSafety:
    id = "cairo.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _SIG_VERIFY.search(fn.body):
                continue
            if _DOMAIN_NONCE.search(fn.body) or _DOMAIN_NONCE.search(fn.params):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' verifies a signature with no nonce or "
                    f"domain/chain-id binding; the signature is replayable"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
