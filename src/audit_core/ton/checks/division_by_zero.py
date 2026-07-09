"""Detector: division by an unguarded coin/amount value (#741).

Sibling of ``rounding-direction`` (which targets truncation *direction*): this
one targets the divide-by-zero trap itself. The TVM's ``DIV``/``DIVR``/
``DIVC`` family throws an integer-overflow exception (code 4) on a zero
denominator rather than returning a sentinel, so dividing a coin/amount value
by a caller-influenced denominator (a total supply, a share count, or a
similar amount-like value) with no zero guard anywhere in the function lets a
degenerate state (an empty pool, a fully-redeemed vault) abort the whole
transaction. We flag amount-like division with no non-zero guard in the
enclosing function.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "division-by-zero"

_DIVISION = re.compile(r"/\s*(?P<denom>[A-Za-z_]\w*)\b(?!\s*\()")
_ZERO_GUARD = re.compile(
    r"!=\s*0\b|>\s*0\b|is_zero|non_zero|not_zero", re.IGNORECASE
)


class DivisionByZero:
    id = "ton.division-by-zero"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _ZERO_GUARD.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith(("//", ";;")):
                    continue
                code = _common.strip_literals(line)
                m = _DIVISION.search(code)
                if not m:
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue
                denom = m.group("denom")
                if denom.isupper():
                    continue  # looks like a named constant, not runtime state
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' divides by '{denom}' with no zero guard "
                        f"in scope; a degenerate (zero) value throws the call"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = DivisionByZero()
register(DETECTOR)
