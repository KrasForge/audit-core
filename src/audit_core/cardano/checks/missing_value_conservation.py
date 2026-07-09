"""Detector: missing value-conservation check (#741).

Sibling of ``missing-value-check`` (which flags a ``spend`` handler that never
inspects ``self.outputs`` *at all*): this one flags the narrower, more
sub­tle gap -- a ``spend``/``mint`` handler that does inspect the transaction's
outputs (or its own minted value) but never ties a specific quantity to an
expected amount. Checking that an output merely exists, or that it goes to
the right address, says nothing about how much value it carries; without an
explicit ``assets.lovelace_of(...)``/``value.quantity_of(...)``-style
comparison, an attacker-constructed transaction can satisfy every structural
check while shortchanging the actual payout, deposit, or minted quantity. We
flag ``spend`` handlers that reference ``self.outputs`` and ``mint`` handlers
that reference ``self.mint`` -- both with amount-like evidence in scope -- but
never read a specific value quantity off of them.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "missing-value-conservation"

_VALUE_QUANTITY_REF = re.compile(
    r"assets\.lovelace_of\s*\(|value\.lovelace_of\s*\(|value\.quantity_of\s*\(|"
    r"assets\.quantity_of\s*\(|assets\.merge\s*\(|value\.merge\s*\(",
    re.IGNORECASE,
)


class MissingValueConservation:
    id = "cardano.missing-value-conservation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose not in ("spend", "mint"):
                continue
            hay = fn.params + "\n" + fn.body
            if not _common.AMOUNT_HINT.search(hay):
                continue  # no evidence this handler moves/mints value at all

            if fn.purpose == "spend":
                if not _common.references_outputs(fn.body):
                    continue  # missing-value-check's territory
            else:  # mint
                if not _common.MINT_REF_RE.search(fn.body):
                    continue  # unchecked-mint's territory

            if _VALUE_QUANTITY_REF.search(fn.body):
                continue

            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' "
                    f"inspects outputs/mint structurally but never reads a "
                    f"specific value quantity off them; a payout/deposit/"
                    f"mint amount is not actually conserved"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = MissingValueConservation()
register(DETECTOR)
