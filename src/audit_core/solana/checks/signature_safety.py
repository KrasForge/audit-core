"""Detector: signature safety (#557).

An off-chain ed25519 / secp256k1 signature verified on-chain must bind the
message to a single use: without a nonce / used-marker check, a valid signature
can be replayed across instructions or transactions. This flags a signature
verification path (ed25519 program, ``secp256k1_recover``, ``verify``) in a file
that carries no nonce / replay guard.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "signature-safety"

_SIG_VERIFY = re.compile(
    r"\bed25519\b|\bsecp256k1_recover\b|\bverify_signature\b|\bsignature\b"
    r"|\bload_instruction_at_checked\b"
)
_REPLAY_GUARD = re.compile(
    r"\bnonce\b|\balready_used\b|\bused_nonces?\b|\breplay\b|\bconsumed\b"
    r"|\bmessage_hash\b|\bseen\b"
)


class SignatureSafety:
    id = "solana.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if not _SIG_VERIFY.search(sf.text):
                continue
            if _REPLAY_GUARD.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _SIG_VERIFY.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            "signature verified without a nonce / replay guard; "
                            "the signature can be replayed"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
