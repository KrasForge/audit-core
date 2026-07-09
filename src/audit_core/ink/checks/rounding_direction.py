"""Detector: rounding / precision-direction (#622).

Integer division truncates toward zero. When the quotient is an amount credited
to the caller (shares minted, tokens owed), rounding down should favor the
protocol, not the user; the value the *protocol* keeps should round up. This
flags a division producing a returned amount that lacks a ceil/round-up
adjustment (``+ d - 1``, ``div_ceil``, ``ceil``).
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "rounding-direction"

_DIV = re.compile(r"[\w.)\]]\s*/\s*\w")
_CEIL = re.compile(r"-\s*1\s*\)|\+\s*1\b|div_ceil|round_up|ceil|checked_ceil")


class RoundingDirection:
    id = "ink.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                code = "\n".join(_common.strip_literals(ln) for ln in body.splitlines())
                if not _DIV.search(code) or _CEIL.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="low",
                    confidence=0.35,
                    message=(
                        f"message '{m.group('name')}' divides without a rounding "
                        f"direction guard; truncation may favor the user"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
