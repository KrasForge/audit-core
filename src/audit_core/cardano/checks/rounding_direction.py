"""Detector: rounding / precision-direction.

Aiken's ``Int`` division (``/``) truncates; when a validator computes an
amount a counterparty receives (a payout, a swap output, a share redemption)
with plain division, truncation can favour the counterparty and be farmed by
repeating the transaction at the smallest viable size. We flag amount-like
division with no explicit rounding correction.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "rounding-direction"

_DIVISION = re.compile(r"/\s*[A-Za-z0-9_.\(]")
_ROUND_CORRECTED = re.compile(
    r"round_up|ceil|floor|mul_div|muldiv|\+\s*\w[\w.]*\s*-\s*1",
    re.IGNORECASE,
)


class RoundingDirection:
    id = "cardano.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _ROUND_CORRECTED.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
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
                        f"'{_common.context_label(fn)}' divides amount-like "
                        f"values with no explicit rounding direction; truncation "
                        f"may favour the counterparty"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=_common.context_label(fn),
                ))
                break
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
