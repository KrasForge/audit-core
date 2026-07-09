"""Detector: input validation of external amounts.

An exported function that takes an amount-like integer argument (``amount``,
``value``, ``shares``, ``fee`` ...) should validate it before use: a zero or
negative ``i128`` amount, or an out-of-range value, otherwise flows straight
into transfers and storage. This flags such an argument that is never guarded by
a comparison, ``require!`` / ``assert!``, or ``panic_with_error`` in the body.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "input-validation"

_INT_TYPES = frozenset({"i128", "u128", "i64", "u64", "i32", "u32", "i256", "u256"})
_AMOUNT_NAME = re.compile(
    r"amount|value|qty|quantity|count|price|fee|shares|deposit|withdraw|stake",
    re.IGNORECASE,
)


def _is_validated(body: str, name: str) -> bool:
    esc = re.escape(name)
    guard = re.compile(
        rf"{esc}\s*(?:<=|>=|<|>|==|!=)"
        rf"|(?:<=|>=|<|>|==|!=)\s*{esc}\b"
        rf"|require!\s*\([^)]*{esc}"
        rf"|assert!?\s*\([^)]*{esc}"
        rf"|panic\w*\s*\([^)]*{esc}"
        rf"|if\s+{esc}\b"
    )
    return bool(guard.search(body))


class InputValidation:
    id = "soroban.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            for name, ty in _common.params(fn):
                if ty not in _INT_TYPES or not _AMOUNT_NAME.search(name):
                    continue
                if _is_validated(fn.body, name):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="low",
                    confidence=0.4,
                    message=(
                        f"amount argument '{name}' in '{fn.name}' is used without "
                        f"a zero / range check"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
