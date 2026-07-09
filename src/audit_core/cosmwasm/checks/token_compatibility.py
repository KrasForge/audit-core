"""Detector: asset / token compatibility (#592).

Assuming a fixed token precision (a hardcoded ``10.pow(6)`` / ``decimals = 6``)
breaks the moment the contract handles a token with different decimals, and the
scaling silently mis-values every amount. Decimals must be read from the token
(cw20 ``TokenInfo`` / a denom metadata query) rather than baked in. This detector
flags a hardcoded decimals exponent or literal.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "token-compatibility"

# A power-of-ten scaling with a hardcoded integer exponent, or a decimals field
# assigned a bare integer literal.
_HARDCODED = re.compile(
    r"\.pow\(\s*\d+\s*\)|\bdecimals\b\s*[:=]\s*\d+", re.IGNORECASE
)


class TokenCompatibility:
    id = "cosmwasm.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, raw in enumerate(sf.text.splitlines(), start=1):
                code = _common.strip_literals(raw)
                if not _HARDCODED.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "hardcoded token decimals / power-of-ten scale; read decimals "
                        "from the token (cw20 TokenInfo / denom metadata) instead"
                    ),
                    file=sf.path,
                    line=i,
                ))
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
