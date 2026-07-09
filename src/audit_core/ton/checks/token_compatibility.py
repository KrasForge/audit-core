"""Detector: Jetton / token compatibility.

Hardcoding Jetton decimals (e.g. ``amount * 1000000000`` or
``amount * 10 ** 9``) breaks the moment the contract handles a Jetton with a
different precision, mispricing every amount. We flag hardcoded-decimal
scaling that does not read the wallet's actual data.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "token-compatibility"

# Hardcoded decimal scaling: a power-of-ten literal or exponent syntax.
_HARDCODED = re.compile(
    r"\*\*\s*\d+|\b1[_0]{5,}\b|decimals\s*[:=]\s*\d+|DECIMALS\s*[:=]\s*\d+"
)
_DYNAMIC = re.compile(r"get_wallet_data\s*\(\)|\.decimals\b|jetton_content")


class TokenCompatibility:
    id = "ton.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith(("//", ";;")):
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
                        f"'{fn.name}' hardcodes Jetton decimals instead of "
                        f"reading the wallet's own data (breaks "
                        f"non-standard Jettons)"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
