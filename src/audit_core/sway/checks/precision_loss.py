"""Detector: precision loss via truncating cast (#736).

Sibling of ``unchecked-arithmetic`` (raw ``+``/``-``/``*`` overflow) and
``rounding-direction`` (truncating division): this one targets a narrowing
``as uN`` cast applied to an amount-like value. Sway's integer cast silently
truncates the high bits instead of panicking, so an attacker who can push the
pre-cast value above the target width can make the cast wrap to a small (or
zero) amount. The safe form is a checked ``<T as TryFrom<U>>::try_from`` /
``u32::try_from`` conversion that surfaces the overflow, or an explicit bounds
``require``/``assert`` immediately around the cast.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "precision-loss"

_CAST = re.compile(r"\bas\s+u(?:8|16|32|64|256)\b")
_CHECKED_CONVERSION = re.compile(r"try_from|TryFrom|try_into|TryInto")
_BOUNDS_GUARD = re.compile(
    r"\b(?:require|assert|assert_eq|assert_ne)\s*\([^)]*(?:<=|>=|<|>)[^)]*\)",
    re.IGNORECASE,
)


class PrecisionLoss:
    id = "sway.precision-loss"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            lines = fn.body.splitlines()
            for i, raw in enumerate(lines):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if not _CAST.search(code):
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue
                if _CHECKED_CONVERSION.search(code):
                    continue
                prev_line = _common.strip_literals(lines[i - 1].strip()) if i > 0 else ""
                if _BOUNDS_GUARD.search(code) or _BOUNDS_GUARD.search(prev_line):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' truncates an amount-like value with a "
                        f"narrowing 'as u..' cast; use a checked try_from or an "
                        f"explicit bounds require/assert around the cast instead "
                        f"of silently wrapping"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
