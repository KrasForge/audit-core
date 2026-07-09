"""Detector: input validation.

A handler that takes an amount-like Int field (from the datum, the redeemer,
or a validator compile-time parameter) and uses it with no zero/range check can
be driven with degenerate values (0, a negative Int -- Aiken's ``Int`` has no
lower bound). We flag such parameters that carry no comparison/``expect``
guard anywhere in the body.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "input-validation"

_INT_TYPES = frozenset({"Int"})
_AMOUNT_NAME = re.compile(
    r"amount|value|qty|quantity|count|price|fee|shares|deposit|withdraw|stake|"
    r"lovelace|payout",
    re.IGNORECASE,
)


def _is_validated(body: str, name: str) -> bool:
    esc = re.escape(name)
    guard = re.compile(
        rf"{esc}\s*(?:<=|>=|<|>|==|!=)"
        rf"|(?:<=|>=|<|>|==|!=)\s*{esc}\b"
        rf"|expect\s+[^\n]*{esc}"
        rf"|if\s+{esc}\b"
    )
    return bool(guard.search(body))


class InputValidation:
    id = "cardano.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            for name, ty in _common.params(fn):
                if ty not in _INT_TYPES or not _AMOUNT_NAME.search(name):
                    continue
                if name not in fn.body:
                    continue  # unused parameter: not this detector's concern
                if _is_validated(fn.body, name):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{_common.context_label(fn)}' uses amount argument "
                        f"'{name}' with no zero/range validation"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=_common.context_label(fn),
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
