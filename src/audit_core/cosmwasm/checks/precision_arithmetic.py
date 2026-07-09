"""Detector: arithmetic precision / truncating casts (#571).

Beyond the wrap/panic overflow that ``integer-overflow`` covers, CosmWasm value
math loses precision through narrowing casts (``as u64`` on a ``u128`` amount)
and unchecked conversions. A truncating ``as`` cast on an amount silently drops
the high bits; the safe form is a checked ``try_from`` / ``try_into``. This
detector flags a truncating integer cast that is not a checked conversion.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "precision-arithmetic"

_CAST = re.compile(r"\bas\s+(u|i)(8|16|32|64|128)\b")
_CHECKED = re.compile(r"try_from|try_into|TryFrom|TryInto")


class PrecisionArithmetic:
    id = "cosmwasm.precision-arithmetic"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, raw in enumerate(sf.text.splitlines(), start=1):
                code = _common.strip_literals(raw)
                if not _CAST.search(code):
                    continue
                if _CHECKED.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "truncating integer cast ('as u../as i..') on a value; "
                        "use a checked try_from/try_into to avoid silent precision loss"
                    ),
                    file=sf.path,
                    line=i,
                ))
        return findings


DETECTOR = PrecisionArithmetic()
register(DETECTOR)
