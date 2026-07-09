"""Detector: predicate spendable by anyone.

A predicate's ``main()`` returns whether the UTXO it guards may be spent; if it
returns without checking a signature, an owner ``b256``/``Address``, or any
other authorization primitive, the coins are spendable by *anyone* who submits
a transaction that reaches the predicate, not just the intended owner. We flag
a predicate program whose ``main()`` body carries no signature/owner check.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "predicate-auth"

_AUTH_SIGNAL = re.compile(
    r"\bec_recover(?:_address|_evm_address)?\s*\(|\bB512\b|\bb256\b|"
    r"\bowner\b|\bsignature\b|\bsigner\b|\bpubkey\b|\bpublic_key\b",
    re.IGNORECASE,
)


class PredicateAuth:
    id = "sway.predicate-auth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.impl_type != "<predicate>":
                continue
            if _AUTH_SIGNAL.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    "predicate main() has no signature/owner/b256 check; the "
                    "guarded UTXO is spendable by anyone"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = PredicateAuth()
register(DETECTOR)
