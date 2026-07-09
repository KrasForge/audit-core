"""Detector: precision loss via divide-before-multiply (#741).

Aiken's ``Int`` is arbitrary-precision, so it never wraps the way a fixed-
width integer can -- but its ``/`` still truncates, and *when* that
truncation happens matters. ``amount / total * rate`` throws away the
division's remainder before the multiplication ever runs, silently losing
precision that ``amount * rate / total`` (multiply first, divide last) would
have kept. This is the classic "divide before multiply" bug: individually the
division and the multiplication may each look fine, and neither
``arithmetic-overflow`` (unguarded ``+``/``-``/``*``) nor ``rounding-
direction`` (division with no rounding correction) targets the *ordering* of
the two operations. We flag a division immediately followed by a
multiplication on amount-like operands, on one line, with no ``mul_div``-style
helper in the function that would already do this correctly in one step.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "precision-loss"

_DIVIDE_THEN_MULTIPLY = re.compile(
    r"[A-Za-z0-9_.\)\]]\s*/\s*[A-Za-z0-9_.\(]+\s*\*\s*[A-Za-z0-9_.\(]"
)
_SAFE_HELPER = re.compile(r"mul_div|muldiv", re.IGNORECASE)


class PrecisionLoss:
    id = "cardano.precision-loss"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _SAFE_HELPER.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if not _DIVIDE_THEN_MULTIPLY.search(code):
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{_common.context_label(fn)}' divides before "
                        f"multiplying amount-like values; reordering to "
                        f"multiply-then-divide avoids losing precision to "
                        f"early truncation"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=_common.context_label(fn),
                ))
                break
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
