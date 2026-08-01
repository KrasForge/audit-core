"""Detector: CallFlags::ALLOW_REENTRY enabled.

ink! disables reentrancy on cross-contract calls by default. Explicitly turning
it back on — ``CallFlags::ALLOW_REENTRY`` / ``set_allow_reentry(true)`` — re-opens
the contract to reentrant calls from the callee and is a frequent source of ink!
reentrancy bugs. We flag the opt-in marker; it is a near-zero-false-positive
signal (the flag has to be typed on purpose).
"""

from __future__ import annotations

import re

from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "allow-reentry-flag"

_ALLOW_REENTRY = re.compile(
    r"\bALLOW_REENTRY\b|set_allow_reentry\s*\(\s*true\b|allow_reentry\s*\(\s*true\b",
)


class AllowReentryFlag:
    id = "ink.allow-reentry-flag"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m in _ALLOW_REENTRY.finditer(sf.text):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        "cross-contract call enables ALLOW_REENTRY, which re-opens "
                        "reentrancy. Guard state or drop the flag"
                    ),
                    file=sf.path,
                    line=sf.text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = AllowReentryFlag()
register(DETECTOR)
