"""Detector: DoS & griefing (#554).

Solana instructions run under a fixed compute budget. Iterating an
attacker-sized collection - most often ``ctx.remaining_accounts`` - with no
upper bound lets a griefer pass enough accounts to blow the budget and wedge the
instruction for everyone. A ``require!(...len() <= MAX)`` bound before the loop
closes it.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "dos-griefing"

# An unbounded loop over the caller-supplied account slice.
_UNBOUNDED_LOOP = re.compile(
    r"\bfor\b[^\n]*\b(?:remaining_accounts|ctx\.accounts\.\w+)\b[^\n]*\.iter\(\)"
    r"|\bfor\b[^\n]*\bremaining_accounts\b"
)
_LEN_BOUND = re.compile(r"\.len\(\)\s*(?:<=|<|==)|require!\s*\([^)]*\.len\(\)")


class DosGriefing:
    id = "solana.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if not _UNBOUNDED_LOOP.search(sf.text):
                continue
            has_bound = bool(_LEN_BOUND.search(sf.text))
            if has_bound:
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _UNBOUNDED_LOOP.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message=(
                            "unbounded loop over caller-supplied accounts; a "
                            "griefer can exhaust the compute budget (bound the len)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
