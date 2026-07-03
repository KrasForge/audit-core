"""Detector: flash-loan-style economic bugs (hot potato).

Move models flash loans with the "hot potato": a struct with *no* abilities
(cannot be copied, dropped, stored, or keyed) that must be consumed by a
matching call in the same transaction. A public function that hands out value
(``Coin`` / ``Balance``) together with a hot-potato receipt is a flash-loan
borrow; the paired repay must enforce that at least the borrowed amount comes
back. This detector surfaces that flow so the repayment invariant is reviewed.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "economic-invariant"
_VALUE_TYPE = re.compile(r"\b(Coin|Balance|FungibleAsset)\b")


class EconomicInvariant:
    id = "move.economic-invariant"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        hot_potatoes = {s.name for s in _common.structs(ctx) if not s.abilities}
        if not hot_potatoes:
            return []

        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.visibility not in ("public", "friend", "package"):
                continue
            ret = fn.ret or ""
            gives_value = bool(_VALUE_TYPE.search(ret))
            gives_receipt = any(re.search(rf"\b{re.escape(hp)}\b", ret) for hp in hot_potatoes)
            if gives_value and gives_receipt:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"'{fn.name}' returns value plus a hot-potato receipt "
                        f"(flash-loan flow); confirm the repayment invariant"
                    ),
                    file=fn.file,
                    line=fn.line,
                    module=fn.module,
                    function=fn.name,
                ))
        return findings


DETECTOR = EconomicInvariant()
register(DETECTOR)
