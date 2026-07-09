"""Detector: signature safety (#599).

An ed25519 / multisig verification that authorises an action must bind the
signed message to a nonce (anti-replay) and a domain (anti-cross-protocol). A
module that calls ``ed25519::signature_verify_strict`` (or similar) with no
nonce / sequence / domain marker anywhere in scope is replayable.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "signature-safety"

_VERIFY = re.compile(
    r"\b(signature_verify_strict|signature_verify|ed25519_verify|verify_strict|"
    r"secp256k1_ecdsa_recover)\b"
)
_BINDING = re.compile(
    r"nonce|sequence|domain|replay|\bused\b|is_used|consumed|chain_id|expiry|deadline"
)


class SignatureSafety:
    id = "move.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if _BINDING.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _VERIFY.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            "signature verification with no nonce/domain binding; "
                            "the signed message can be replayed"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
