"""Detector: asset / token compatibility (#558).

SPL Token-2022 mints can carry extensions - transfer fees, transfer hooks -
that change how much value actually moves, and their decimals are not fixed.
Hardcoding a decimals factor (``* 1_000_000_000``, ``10u64.pow(9)``) instead of
reading ``mint.decimals`` breaks against mints with other decimals and ignores
fee-on-transfer accounting.
"""

from __future__ import annotations

import re

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "token-compatibility"

# Hardcoded decimal scaling factors (9, 6 decimals are the usual literals).
_HARDCODED = re.compile(
    r"1_000_000_000\b|1000000000\b|1_000_000\b|1000000\b"
    r"|10u?(?:32|64|128)?\.pow\(\s*\d+\s*\)"
)
_READS_DECIMALS = re.compile(r"\.decimals\b|\bget_mint\b|\bmint\.decimals\b")


class TokenCompatibility:
    id = "solana.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if _READS_DECIMALS.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _HARDCODED.search(_common.strip_literals(line)):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "hardcoded token decimals / scaling factor; read "
                            "mint.decimals and account for Token-2022 fees/hooks"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
