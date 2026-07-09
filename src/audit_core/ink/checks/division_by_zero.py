"""Detector: division by an unguarded amount-like value (#736, ports rust_wasm #732).

Sibling of ``rounding-direction`` (which targets truncation *direction*, not
whether a guard exists at all): this one targets the divide-by-zero panic
itself. Rust traps on integer division by zero (a hard abort, not a wrap),
so dividing by a caller-influenced denominator (a total-supply, share
count, or similar amount-like value) with no zero guard anywhere in the
enclosing message lets a degenerate state (an empty pool, a fully-redeemed
vault) panic the call. We flag amount-like division with no
``checked_div``/non-zero guard in the enclosing message.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "division-by-zero"

_DIVISION = re.compile(r"/\s*(?P<denom>[A-Za-z_]\w*)\b(?!\s*\()")
_ZERO_GUARD = re.compile(
    r"checked_div|checked_rem|!=\s*0\b|>\s*0\b|is_zero|non_zero|not_zero|NonZero",
    re.IGNORECASE,
)
_AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|price|fee|"
    r"deposit|withdraw|stake|reward|liquidity|collateral|value)\w*",
    re.IGNORECASE,
)


class DivisionByZero:
    id = "ink.division-by-zero"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if _ZERO_GUARD.search(body):
                    continue
                line = text.count("\n", 0, m.start()) + 1
                for raw in body.splitlines():
                    stripped = raw.strip()
                    if stripped.startswith("//"):
                        continue
                    code = _common.strip_literals(stripped)
                    dm = _DIVISION.search(code)
                    if not dm:
                        continue
                    if not _AMOUNT_HINT.search(code):
                        continue
                    denom = dm.group("denom")
                    if denom.isupper():
                        continue  # looks like a named constant, not runtime state
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            f"message '{m.group('name')}' divides by '{denom}' with no "
                            f"zero guard in scope; a degenerate (zero) value traps the "
                            f"call"
                        ),
                        file=sf.path,
                        line=line,
                        message_name=m.group("name"),
                    ))
                    break
        return findings


DETECTOR = DivisionByZero()
register(DETECTOR)
