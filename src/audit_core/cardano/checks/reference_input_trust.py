"""Detector: unpinned reference-input trust (#741).

CIP-31 reference inputs let a validator read a UTXO's datum without spending
it -- the standard way to consume an oracle price feed or a shared registry on
Cardano. But ``self.reference_inputs`` is itself just another list the
transaction author controls: nothing about *being listed as a reference
input* proves the UTXO came from the oracle's own script or was produced by
anyone trustworthy. A handler that reads a reference input's ``.datum`` and
acts on it with no check that the reference input's address/credential (or a
pinned beacon/NFT policy) matches the expected oracle can be fed an
attacker-fabricated reference input carrying an attacker-chosen datum. This is
distinct from ``oracle-datum-staleness`` (which covers *freshness*, not
*authenticity*): a perfectly fresh, self-consistent, entirely fake datum
passes that check too. We flag handlers that read a reference input's datum
with no address/credential/policy pin anywhere in the body.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "reference-input-trust"

_REFERENCE_INPUT_USE = re.compile(r"\breference_inputs\b", re.IGNORECASE)
_ORIGIN_PINNED = re.compile(
    r"payment_credential\b|script_hash\b|policy_id\b|\.address\s*==|"
    r"quantity_of\s*\([^)]*policy|beacon|expected_script|trusted_",
    re.IGNORECASE,
)


class ReferenceInputTrust:
    id = "cardano.reference-input-trust"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if not _REFERENCE_INPUT_USE.search(fn.body):
                continue
            if not _common.OUTPUT_DATUM_RE.search(fn.body):
                continue  # no evidence a reference input's datum is read
            if _ORIGIN_PINNED.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' "
                    f"reads a reference input's datum with no check that "
                    f"the reference input comes from the expected "
                    f"script/address; a fabricated reference input can "
                    f"supply an attacker-chosen datum"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = ReferenceInputTrust()
register(DETECTOR)
