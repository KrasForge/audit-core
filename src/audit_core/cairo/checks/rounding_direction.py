"""Detector: rounding / precision-direction (#572).

Share / amount math that computes a user-credited quantity with a plain
``a * b / c`` rounds *down* by default. When the rounded value is what the user
receives (shares minted, assets previewed, payout), rounding must favor the
protocol, i.e. the direction has to be chosen explicitly (``div_ceil`` /
``(num + denom - 1) / denom``). This detector flags a mul-div in a
share/amount function that does not make its rounding direction explicit.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "rounding-direction"

_MULDIV = re.compile(r"\*[^;\n]*(?<![/])/(?![/])")
_CONTEXT = re.compile(
    r"(?i)\bshares?\b|amount_out|preview|convert|payout|redeem|quote|assets"
)
_EXPLICIT_ROUND = re.compile(r"(?i)div_ceil|round_up|round_down|ceil|-\s*1\s*\)")


class RoundingDirection:
    id = "cairo.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            code = "\n".join(_common.strip_literals(ln) for ln in fn.body.splitlines())
            if not _MULDIV.search(code):
                continue
            if not (_CONTEXT.search(code) or _CONTEXT.search(fn.name)):
                continue
            if _EXPLICIT_ROUND.search(code):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' computes a share/amount with mul-div and no explicit "
                    f"rounding direction; default round-down may favor the user"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
