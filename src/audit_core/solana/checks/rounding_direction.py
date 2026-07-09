"""Detector: rounding / precision direction (#555).

Integer division truncates toward zero. In amount math the rounding direction
must favor the protocol, not the user: round **down** when crediting the user
(shares minted, tokens paid out) and **up** when debiting them (debt, fees
owed). A bare ``/`` or ``checked_div`` on amount-like values, in a file that
never reaches for ``div_ceil`` / an explicit rounding helper, is a sign the
direction was not considered.
"""

from __future__ import annotations

import re

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "rounding-direction"

_AMOUNT = r"(?:amount|shares|assets|owed|debt|payout|fee|reward|collateral)"
_DIV = re.compile(rf"\b{_AMOUNT}\w*\b[^\n]*(?:/\s*\w|\bchecked_div\s*\()", re.IGNORECASE)
_ROUND_HELPER = re.compile(
    r"\bdiv_ceil\b|\bceil_div\b|\bchecked_ceil_div\b|\bround_up\b|\bround_down\b"
    r"|\brounding\b"
)


class RoundingDirection:
    id = "solana.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if _ROUND_HELPER.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _DIV.search(_common.strip_literals(line)):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "amount division with no explicit rounding direction; "
                            "round down on credit and up on debit"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
