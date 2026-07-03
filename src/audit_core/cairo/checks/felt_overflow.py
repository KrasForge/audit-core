"""Detector: felt252 over/underflow and unsafe casts.

felt252 arithmetic wraps modulo the field prime with no overflow abort, so
treating a felt252 as a bounded integer (adding balances, subtracting amounts)
is unsound; value math should use ``u256``. Separately, ``x.try_into().unwrap()``
narrows a felt252 to a sized integer and panics or truncates on out-of-range
input. This detector flags both.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "felt-overflow"

_FELT_DECL = re.compile(r"\b(\w+)\s*:\s*felt252\b")
_UNSAFE_CAST = re.compile(r"\.try_into\(\)\.unwrap\(\)")
_ARITH = re.compile(r"[+\-*]")


class FeltOverflow:
    id = "cairo.felt-overflow"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            felt_names = set(_FELT_DECL.findall(sf.text))
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                if _UNSAFE_CAST.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message="unchecked try_into().unwrap() may panic or truncate",
                        file=sf.path,
                        line=i,
                    ))
                # felt252 value used in arithmetic (wraps mod prime, not u256).
                if _ARITH.search(line):
                    used = [n for n in felt_names if re.search(rf"\b{re.escape(n)}\b", line)]
                    if used and re.search(r"\w\s*[+\-*]\s*\w", line):
                        findings.append(Finding(
                            detector=self.id,
                            category=self.category,
                            severity="medium",
                            confidence=0.45,
                            message=(
                                f"arithmetic on felt252 value(s) {sorted(used)} "
                                f"wraps modulo the field prime; use u256"
                            ),
                            file=sf.path,
                            line=i,
                        ))
        return findings


DETECTOR = FeltOverflow()
register(DETECTOR)
