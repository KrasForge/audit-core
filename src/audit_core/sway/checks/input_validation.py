"""Detector: input validation.

An exported method that takes an amount-like integer parameter and uses it
without any zero or range check can be driven with degenerate inputs (0, MAX).
We flag such parameters that carry no comparison / validation in the body.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "input-validation"

_INT_TYPES = frozenset({"u8", "u16", "u32", "u64", "u256", "U256"})
_AMOUNT_NAME = re.compile(
    r"amount|value|qty|quantity|count|price|fee|shares|deposit|withdraw|stake",
    re.IGNORECASE,
)


def _is_validated(body: str, name: str) -> bool:
    esc = re.escape(name)
    guard = re.compile(
        rf"{esc}\s*(?:<=|>=|<|>|==|!=)"
        rf"|(?:<=|>=|<|>|==|!=)\s*{esc}\b"
        rf"|require\s*\([^)]*{esc}"
        rf"|assert!?\s*\([^)]*{esc}"
        rf"|if\s+{esc}\b"
    )
    return bool(guard.search(body))


class InputValidation:
    id = "sway.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            for name, ty in _common.params(fn):
                if ty not in _INT_TYPES or not _AMOUNT_NAME.search(name):
                    continue
                if not _common.mutates_state(fn.body):
                    continue
                if _is_validated(fn.body, name):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' uses amount argument '{name}' without a "
                        f"zero/range validation"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
