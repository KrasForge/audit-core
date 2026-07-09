"""Detector: input validation.

A function that takes an amount-like integer parameter (FunC ``int``, Tact
``Int``) and uses it to mutate state or send a message with no zero/range
check can be driven with degenerate inputs (0, negative, MAX). Get-methods are
skipped: they are read-only and cannot mutate on-chain state. We flag such
parameters that carry no comparison / validation in the body.
"""

from __future__ import annotations

import re

from audit_core.ton import source
from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "input-validation"

_INT_TYPES = {
    "func": frozenset({"int"}),
    "tact": frozenset({"Int"}),
}


def _is_validated(body: str, name: str) -> bool:
    esc = re.escape(name)
    guard = re.compile(
        rf"{esc}\s*(?:<=|>=|<|>|==|!=)"
        rf"|(?:<=|>=|<|>|==|!=)\s*{esc}\b"
        rf"|throw_unless\s*\([^)]*{esc}"
        rf"|require\s*\([^)]*{esc}"
        rf"|assert\s*\([^)]*{esc}"
    )
    return bool(guard.search(body))


class InputValidation:
    id = "ton.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.kind in source.GET_KINDS:
                continue
            int_types = _INT_TYPES.get(fn.language, frozenset())
            for name, ty in _common.params(fn):
                if ty not in int_types or not _common.AMOUNT_HINT.search(name):
                    continue
                if not (_common.mutates_state(fn.body) or _common.sends_message(fn.body)):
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
