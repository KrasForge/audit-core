"""Detector: asset / token compatibility.

Hardcoding SRC-20 decimals (e.g. ``amount * 1_000_000_000`` or
``10u64.pow(9)``) breaks the moment the contract handles an asset with a
different precision, mispricing every amount. We flag hardcoded-decimal
scaling that does not read the token's actual ``decimals()``.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "token-compatibility"

# Hardcoded decimal scaling: pow with a literal, or a large all-zero literal.
_HARDCODED = re.compile(
    r"\.pow\(\s*\d+\s*\)|10u64\.pow\(\s*\d+\s*\)|\b1[_0]{5,}\b|"
    r"decimals\s*[:=]\s*\d+|DECIMALS\s*[:=]\s*\d+",
)
_DYNAMIC = re.compile(r"\.decimals\(\)")


class TokenCompatibility:
    id = "sway.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if _DYNAMIC.search(code):
                    continue
                if not _HARDCODED.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"'{fn.name}' hardcodes asset decimals instead of reading "
                        f"decimals() (breaks non-standard SRC-20 tokens)"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
