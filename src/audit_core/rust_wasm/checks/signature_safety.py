"""Detector: signature safety (#625).

A signature verified without binding a nonce, domain, chain id, or deadline can
be replayed (or, for malleable schemes, forged into a second valid form). We
flag signature verification with no replay/domain binding in the same function.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"verify_sig|verify_signature|ecrecover|\brecover\b|secp256k1_verify|"
    r"ed25519_verify|check_sig|sr25519_verify|verify_ecdsa",
    re.IGNORECASE,
)
_BINDING = re.compile(
    r"\bnonce\b|\bdomain\b|domain_separator|chain_id|\bdeadline\b|\breplay\b|"
    r"used_signatures|consumed",
    re.IGNORECASE,
)


class SignatureSafety:
    id = "rust_wasm.signature-safety"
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
