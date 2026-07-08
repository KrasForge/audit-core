"""Detector: signature safety (#589).

A contract that verifies a signature (``secp256k1_verify`` / ``ed25519_verify``)
over caller-supplied data must bind the signed payload to a nonce and a domain
(chain id / contract address) and record the nonce as used, or the signature can
be replayed (same message, or the same signature on another chain / contract).
This detector flags a signature verification with no nonce / domain binding.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "signature-safety"

_VERIFY = re.compile(r"secp256k1_verify|ed25519_verify|ed25519_batch_verify|_verify\s*\(")
_BINDING = re.compile(
    r"(?i)nonce|domain|chain_id|replay|USED|sequence|\bsalt\b|contract\.address"
)


class SignatureSafety:
    id = "cosmwasm.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not _VERIFY.search(body):
                    continue
                if _BINDING.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"'{name}' verifies a signature with no nonce / domain "
                        f"binding; the signature is replayable"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
