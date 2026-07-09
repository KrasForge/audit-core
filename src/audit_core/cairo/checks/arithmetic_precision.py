"""Detector: arithmetic / precision on u256 (#565).

Distinct from the ``felt-overflow`` family: this flags u256/integer *division*
whose divisor is not proven non-zero (a felt252/u256 division by zero panics or,
for felt252, is undefined), which is a common precision/DoS footgun in Cairo 1.0
value math. A guarded divisor (``assert(d != 0, ...)`` / ``d.is_zero()``) clears
it.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "arithmetic-precision"

# division between two operands (not a `//` line comment).
_DIVISION = re.compile(r"\w\s*(?<![/])/(?![/])\s*\w")
_ZERO_GUARD = re.compile(
    r"(?i)!=\s*0|is_zero|is_non_zero|assert_not_zero|>\s*0|nonzero|non_zero"
)
# a Cairo short-string literal, e.g. a Pragma pair id like 'ETH/USD' -- its
# slash is not division and must not feed the _DIVISION scan.
_STRING_LITERAL = re.compile(r"'[^'\n]*'")


class ArithmeticPrecision:
    id = "cairo.arithmetic-precision"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            # ignore `//` comment lines and short-string literal contents (a
            # pair id like 'ETH/USD' is not division) when looking for real division.
            body = "\n".join(
                ln for ln in fn.body.splitlines() if not ln.strip().startswith("//")
            )
            body = _STRING_LITERAL.sub("''", body)
            if not _DIVISION.search(body):
                continue
            if _ZERO_GUARD.search(body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' divides without proving the divisor is non-zero; "
                    f"u256/felt252 division by zero panics or truncates"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = ArithmeticPrecision()
register(DETECTOR)
