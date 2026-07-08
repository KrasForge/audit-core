"""Detector: emergency / pause & liveness (#560).

A protocol that moves value should have a guardian / pause path so an incident
can be contained. A program exposing ``withdraw`` / ``redeem`` handlers with no
``pause`` / ``guardian`` / ``emergency`` concept anywhere has no circuit breaker.
(The complementary risk - a pause that also gates withdrawals and so can
permanently brick user funds - is noted in the finding message.)
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "emergency-pause"

_VALUE_HANDLER = re.compile(r"\bfn\s+\w*(?:withdraw|redeem|claim)\w*\s*\(")
_PAUSE = re.compile(r"paus|guardian|emergency|circuit_breaker|frozen|halt", re.IGNORECASE)


class EmergencyPause:
    id = "solana.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if not _VALUE_HANDLER.search(sf.text):
                continue
            if _PAUSE.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _VALUE_HANDLER.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "value-moving handler with no pause / guardian path; "
                            "add an emergency stop (that cannot brick withdrawals)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = EmergencyPause()
register(DETECTOR)
