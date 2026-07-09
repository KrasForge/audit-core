"""Detector: DoS & griefing via unbounded iteration (#594).

A loop whose bound is the length of a caller-supplied vector (or of unbounded
on-chain state) lets an attacker grow the work until the transaction runs out of
gas, bricking the operation for everyone. A bound assertion capping the length
(``assert!(vector::length(v) <= N)``) neutralises it.
"""

from __future__ import annotations

import re

from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "dos-griefing"

_UNBOUNDED_LOOP = re.compile(r"\b(?:while|for)\s*\([^)]*vector::length")
_CAP_ASSERT = re.compile(
    r"assert!\s*\(.*?vector::length.*?(?:<=|<)\s*[\w:]+"
)


class DosGriefing:
    id = "move.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            if not _UNBOUNDED_LOOP.search(sf.text):
                continue
            if _CAP_ASSERT.search(sf.text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _UNBOUNDED_LOOP.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            "loop bound by a dynamic vector length with no cap "
                            "assertion; large input can exhaust gas (DoS)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
