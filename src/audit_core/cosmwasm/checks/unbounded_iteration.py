"""Detector: unbounded iteration / gas exhaustion.

Ranging over a ``Map`` that callers can grow, with no ``limit`` / ``take``,
loads every entry and can exceed the gas limit, bricking the message (a DoS).
This detector flags a ``.range(`` (or ``.keys(`` / ``.prefix(...).range(``) whose
statement has no ``take`` / ``limit`` bound.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "unbounded-iteration"

_RANGE = re.compile(r"\.range\s*\(|\.range_raw\s*\(|\.keys\s*\(")
_BOUND = re.compile(r"\.take\s*\(|\blimit\b|MAX_LIMIT|\.nth\s*\(")


class UnboundedIteration:
    id = "cosmwasm.unbounded-iteration"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _RANGE.finditer(text):
                # The statement is from the match to the next ';'.
                end = text.find(";", m.end())
                stmt = text[m.start():end if end != -1 else len(text)]
                if _BOUND.search(stmt):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        "unbounded range/keys iteration over storage with no "
                        "limit/take; can exhaust gas and brick the message"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UnboundedIteration()
register(DETECTOR)
