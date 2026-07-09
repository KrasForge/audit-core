"""Detector: unchecked minting policy.

A ``mint`` handler authorizes every asset name and quantity minted or burned
under its policy id in one shot -- there is no per-asset callback. A policy
that checks *something* (a signer, a UTXO being spent for one-shot uniqueness)
but never constrains which token names or how many units move under
``self.mint`` lets the same authorization forge an unlimited supply of any
asset name it likes under that policy id. We flag ``mint`` handlers whose body
never inspects ``self.mint`` (e.g. via ``assets.tokens(self.mint, policy_id)``
or ``value.quantity_of(...)``) for a specific name/quantity.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "unchecked-mint"

# Evidence the handler actually scrutinises what was minted: it pulls the
# policy's asset dict out of self.mint and/or reads a specific quantity.
_MINT_SCRUTINY = re.compile(
    r"assets\.tokens\s*\(\s*self\.mint\b"
    r"|value\.quantity_of\s*\(\s*self\.mint\b"
    r"|value\.from_minted_value\s*\(\s*self\.mint\b",
    re.IGNORECASE,
)


class UncheckedMint:
    id = "cardano.unchecked-mint"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "mint":
                continue
            if _MINT_SCRUTINY.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"mint handler on validator '{fn.validator}' places no "
                    f"constraint on the token name/quantity minted under "
                    f"self.mint; any asset name or amount can be forged"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = UncheckedMint()
register(DETECTOR)
