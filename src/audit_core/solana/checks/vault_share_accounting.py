"""Detector: vault / share accounting (#556).

A share-based vault that mints shares from a raw balance ratio
(``amount * total_shares / total_assets``) is open to the classic
first-depositor / inflation attack: the first depositor mints 1 share, donates
assets directly to the vault to inflate the share price, and later depositors
round down to zero shares. A first-deposit special case (``if total_shares == 0
{ ... }``) or a virtual-share/asset offset defuses it.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "vault-share-accounting"

_SHARE_MATH = re.compile(r"\bshares?\b", re.IGNORECASE)
_TOTALS = re.compile(r"\btotal_(?:assets|shares|supply|deposits)\b", re.IGNORECASE)
_DIV = re.compile(r"/\s*\w|\bchecked_div\s*\(")
# A first-deposit guard or a virtual offset closes the inflation vector.
_GUARD = re.compile(
    r"==\s*0|is_zero\(\)|\bvirtual\b|\bVIRTUAL\b|\bMIN_SHARES\b|\binitial_deposit\b"
)


class VaultShareAccounting:
    id = "solana.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            if not (_SHARE_MATH.search(text) and _TOTALS.search(text)
                    and _DIV.search(text)):
                continue
            if _GUARD.search(text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _SHARE_MATH.search(line) and _DIV.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            "shares minted from a raw balance ratio with no "
                            "first-deposit guard / virtual offset (inflation attack)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = VaultShareAccounting()
register(DETECTOR)
