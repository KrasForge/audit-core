"""Detector: re-entrant CPI / callback (#553).

A cross-program invocation hands control to another program. If the caller
performs a CPI *before* finalizing its own state (the checks-effects-
interactions order is violated), a malicious callee can re-enter and observe or
exploit the not-yet-updated state. This flags a state write to
``ctx.accounts.*`` that happens *after* an ``invoke`` / ``invoke_signed`` in the
same handler body.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "reentrancy"

_FN_START = re.compile(r"\bpub\s+fn\s+\w+")
_CPI = re.compile(r"\b(?:invoke|invoke_signed)\s*\(")
# A state mutation of an account field (assignment, not comparison).
_STATE_WRITE = re.compile(r"ctx\.accounts\.[\w.]+\s*[-+*/]?=(?!=)")


class Reentrancy:
    id = "solana.reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            invoked_at = 0  # line of the last CPI in the current fn, 0 = none
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if _FN_START.search(line):
                    invoked_at = 0
                if stripped.startswith("//"):
                    continue
                if _CPI.search(line):
                    invoked_at = i
                    continue
                if invoked_at and _STATE_WRITE.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            "state written after a CPI (line "
                            f"{invoked_at}); finalize state before invoking to "
                            "avoid re-entrant callbacks"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    invoked_at = 0  # one finding per CPI site
        return findings


DETECTOR = Reentrancy()
register(DETECTOR)
