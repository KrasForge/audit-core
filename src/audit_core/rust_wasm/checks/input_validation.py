"""Detector: input validation (#627).

An exported function that takes a numeric/amount-like parameter and uses it
without any zero or range check can be driven with degenerate inputs (0, MAX,
out-of-range bps). We flag such functions when the body carries no comparison /
validation of the input.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "input-validation"

_RISKY_PARAM = re.compile(
    r"\b(amount|fee|price|rate|bps|limit|value|count|min|max|deadline|slippage|"
    r"ratio|weight|duration|period)\w*\s*:",
    re.IGNORECASE,
)
_VALIDATION = re.compile(
    r"<=|>=|<|>|==|!=|is_zero|clamp|\.min\(|\.max\(|require|assert|ensure|"
    r"checked_|saturating_",
)


class InputValidation:
    id = "rust_wasm.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if not _RISKY_PARAM.search(fn.params):
                continue
            if not _common.mutates_state(fn.body):
                continue
            if _VALIDATION.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' uses a numeric parameter without a zero/range "
                    f"validation"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
