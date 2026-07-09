"""Detector: division by an unguarded amount-like value.

Sibling of ``rounding-direction`` (which targets truncation *direction*, not
the divide-by-zero panic itself): Rust traps on integer division by zero - a
hard abort, not a wrapped result - so dividing by a caller-influenced
denominator (a total-supply, share count, or similar amount-like value) with
no zero guard anywhere in the function lets a degenerate state (an empty
pool, a fully-redeemed vault) panic the call. We flag amount-like division
with no ``checked_div`` / non-zero guard in the enclosing function.

The amount-hint is defined locally since the Soroban ``_common`` module does
not export one (matching the convention already used by
``rounding_direction.py``).
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "division-by-zero"

_AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|price|fee|"
    r"deposit|withdraw|stake|reward|liquidity|collateral|value|rate)\w*",
    re.IGNORECASE,
)
_DIVISION = re.compile(r"/\s*(?P<denom>[A-Za-z_]\w*)\b(?!\s*\()")
_ZERO_GUARD = re.compile(
    r"checked_div|checked_rem|!=\s*0\b|>\s*0\b|is_zero|non_zero|not_zero|"
    r"NonZero",
    re.IGNORECASE,
)


class DivisionByZero:
    id = "soroban.division-by-zero"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _ZERO_GUARD.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                m = _DIVISION.search(code)
                if not m:
                    continue
                if not _AMOUNT_HINT.search(code):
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
                        f"'{fn.name}' divides by '{denom}' with no zero "
                        f"guard in scope; a degenerate (zero) value traps "
                        f"the call"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = DivisionByZero()
register(DETECTOR)
