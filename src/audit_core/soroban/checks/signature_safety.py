"""Detector: signature safety / replay.

Soroban's normal authorization is ``require_auth`` (covered by the
missing-require-auth detector). Contracts that instead verify a *custom*
signature (``env.crypto().ed25519_verify`` / secp256k1) must bind a nonce,
ledger, or expiration or the signature can be replayed. We flag signature
verification with no replay/expiry binding in the same function.

Mirrors the rust_wasm signature-safety detector, tuned for the soroban_sdk
crypto API.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"ed25519_verify|secp256k1_verify|secp256r1_verify|secp256k1_recover|"
    r"verify_sig|verify_signature|check_sig|\brecover\(",
    re.IGNORECASE,
)
_BINDING = re.compile(
    r"\bnonce\b|\breplay\b|used_signatures|consumed|\bexpiration\b|\bdeadline\b|"
    r"\bledger\b|sequence|\bdomain\b",
    re.IGNORECASE,
)


class SignatureSafety:
    id = "soroban.signature-safety"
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
                    f"'{fn.name}' verifies a signature without nonce/ledger/"
                    f"expiration binding (replay risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
