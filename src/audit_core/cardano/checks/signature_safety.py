"""Detector: replayable signature (missing message-freshness binding).

A validator that authorizes an action by verifying a raw ed25519/schnorr
signature over a message -- via ``verify_ed25519_signature`` /
``verify_schnorr_signature`` -- proves only that the signer signed *that
message*, not that they signed it *for this transaction, now*. If the signed
message carries no freshness binding (a ``nonce``/``counter`` consumed on use,
a ``deadline`` checked against the transaction's ``validity_range``, or the
validity ``interval`` itself), the very same signature can be replayed in a
second transaction to authorize the action again -- the eUTXO analogue of a
signature-replay bug. We flag handlers that call a signature-verification
builtin with no nonce/counter/deadline/validity-range binding anywhere in the
same handler.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "signature-safety"

# A raw signature-verification builtin (as opposed to `must_be_signed_by`,
# which reads the ledger-populated `extra_signatories` and is bound to the tx).
_SIG_VERIFY = re.compile(
    r"verify_ed25519_signature|verify_schnorr_signature|verify_signature",
    re.IGNORECASE,
)
# A message-freshness binding that stops the signature being replayed.
_FRESHNESS = re.compile(
    r"\bnonce\b|\bcounter\b|\bdeadline\b|validity_range|\binterval\w*",
    re.IGNORECASE,
)


class SignatureSafety:
    id = "cardano.signature-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if not _SIG_VERIFY.search(fn.body):
                continue
            if _FRESHNESS.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' "
                    f"verifies a raw signature with no message-freshness "
                    f"binding (nonce / counter / deadline / validity_range); "
                    f"the signature is replayable in another transaction"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = SignatureSafety()
register(DETECTOR)
