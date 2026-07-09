"""Detector: token compatibility.

Hardcoding token decimals (e.g. ``10i128.pow(7)`` or ``decimals = 7``) breaks
the moment the contract handles a token with a different precision, mispricing
every amount. We flag hardcoded-decimal scaling that does not read the token's
actual ``decimals()``.

Mirrors the rust_wasm token-compatibility detector; the Stellar convention of 7
decimals makes hardcoding especially common here.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "token-compatibility"

_HARDCODED = re.compile(
    r"\.pow\(\s*\d+\s*\)|10\s*\*\*\s*\d+|\b1[_0]{5,}\b|"
    r"decimals\s*[:=]\s*\d+|DECIMALS\s*[:=]\s*\d+|SCALAR\s*[:=]\s*\d+",
)
_DYNAMIC = re.compile(r"\.decimals\(\)")


class TokenCompatibility:
    id = "soroban.token-compatibility"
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
                        f"'{fn.name}' hardcodes token decimals instead of reading "
                        f"decimals() (breaks non-standard tokens)"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
