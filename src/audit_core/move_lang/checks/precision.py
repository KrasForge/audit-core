"""Detector: precision / scaling in mul-div chains (#582).

Sibling of ``arithmetic-overflow``: this one targets ``a * b / c`` share/fee
math performed on native-width integers without first widening to ``u128``. The
intermediate product can overflow (aborting) or, when reordered to dodge the
abort, silently lose precision. Chains that widen with ``as u128`` before the
multiply are considered safe.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "precision-loss"

# multiply that is later divided on the same line: a * b / c
_MUL_DIV = re.compile(r"\*[^;/]*?/")


class PrecisionLoss:
    id = "move.precision-loss"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if "u128" in code or "u256" in code:
                    continue  # already widened
                if _MUL_DIV.search(code):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message=(
                            "multiply-then-divide on native-width integers without "
                            "widening to u128 risks overflow or precision loss"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
