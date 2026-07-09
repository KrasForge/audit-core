"""Detector: arithmetic overflow / precision loss.

Move aborts on native integer overflow, so the dangerous arithmetic bugs are the
silent ones: division before multiplication (which loses precision on integer
math) and narrowing ``as`` casts (``u128 as u64``, ``x as u8``) that truncate
without aborting. Both commonly appear in fee, share, and reward math.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "arithmetic-overflow"

# a / b * c  ->  integer division loses the remainder before the multiply.
_DIV_BEFORE_MUL = re.compile(r"/\s*[\w().]+\s*\*")
# Narrowing casts: to u8/u16/u32 always; to u64 only when a u128 is in play.
_NARROW_CAST = re.compile(r"\bas\s+(u8|u16|u32)\b")
_U64_CAST = re.compile(r"\bas\s+u64\b")


class ArithmeticOverflow:
    id = "move.arithmetic-overflow"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            wide_in_file = "u128" in sf.text or "u256" in sf.text
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if _DIV_BEFORE_MUL.search(code):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message="division before multiplication loses precision",
                        file=sf.path,
                        line=i,
                    ))
                if _NARROW_CAST.search(code) or (_U64_CAST.search(code) and wide_in_file):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message="narrowing integer cast may truncate silently",
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = ArithmeticOverflow()
register(DETECTOR)
