"""Detector: signature safety — replay / domain binding (#630).

A message that recovers/verifies a signature (``ecdsa_recover``,
``sr25519_verify``, ``ecdsa_verify``) but binds no nonce, domain, or chain id
lets a valid signature be replayed (and, for ECDSA, is exposed to malleability).
This flags such verification when no nonce/domain marker is present.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "signature-safety"

_VERIFY = re.compile(
    r"ecdsa_recover|sr25519_verify|ecdsa_verify|ed25519_verify|verify_signature"
)
_BINDING = re.compile(
    r"(?i)\bnonce\b|\bdomain\b|chain_id|used_signatures|replay|\bused\b"
)


class SignatureSafety:
    id = "ink.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _VERIFY.search(body) or _BINDING.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"message '{m.group('name')}' verifies a signature without "
                        f"nonce/domain binding; replayable"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
