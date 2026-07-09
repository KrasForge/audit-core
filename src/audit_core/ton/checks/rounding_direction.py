"""Detector: rounding / precision-direction.

Integer division truncates toward zero. When a contract computes an amount the
user receives (or shares minted) with plain division, truncation can favour
the user and be farmed. We flag amount-like division with no explicit
rounding correction (``muldivr``/``muldivc``, ``+ denom - 1``, ...).
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "rounding-direction"

_DIVISION = re.compile(r"/\s*[A-Za-z0-9_.\(]")
_ROUND_CORRECTED = re.compile(
    r"muldivr|muldivc|round_up|ceil|floor|\+\s*\w[\w.]*\s*-\s*1", re.IGNORECASE
)


class RoundingDirection:
    id = "ton.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _ROUND_CORRECTED.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith(("//", ";;")):
                    continue
                code = _common.strip_literals(line)
                if not _DIVISION.search(code):
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' divides amount-like values with no "
                        f"explicit rounding direction; truncation may favour "
                        f"the user"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
