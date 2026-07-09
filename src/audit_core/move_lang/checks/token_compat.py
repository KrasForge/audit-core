"""Detector: asset / token compatibility (#601).

Hardcoding a token's decimals (a bare ``1000000`` / ``100000000`` scale, or
``pow(10, 8)`` with a literal exponent) bakes in an assumption that breaks the
moment the module is used with a coin of different precision. Decimals must be
read from the coin metadata (``coin::decimals<T>()`` / ``fungible_asset::
decimals``) at runtime.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "token-compatibility"

# Bare powers-of-ten scale factors (1e6 .. 1e12) used as decimal scaling.
_DECIMAL_LIT = re.compile(r"\b(1000000|10000000|100000000|1000000000|10000000000|1000000000000)\b")
# pow(10, <literal>) — a hardcoded decimals exponent (not coin::decimals<T>()).
_HARDCODED_POW = re.compile(r"pow\s*\(\s*10\s*,\s*\d+\s*\)")


class TokenCompatibility:
    id = "move.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if _DECIMAL_LIT.search(code) or _HARDCODED_POW.search(code):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "hardcoded decimals / scale factor; read decimals from the "
                            "coin metadata (coin::decimals<T>()) instead of assuming"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
