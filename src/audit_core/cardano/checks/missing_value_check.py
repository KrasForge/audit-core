"""Detector: missing output / continuing-value check.

A ``spend`` validator is a pure predicate over ``(datum, redeemer, self)``: if
its logic never inspects ``self.outputs`` (or a continuing output derived from
them), nothing in the validator constrains where the locked value actually
goes. An attacker can submit a transaction that satisfies every other check
(a valid signature, a valid redeemer shape, ...) while sending the value to an
address of their choosing. We flag ``spend`` handlers that look like they move
value (they reference an amount-like datum/redeemer field) but never read
``self.outputs``.
"""

from __future__ import annotations

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "missing-value-check"


class MissingValueCheck:
    id = "cardano.missing-value-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "spend":
                continue
            hay = fn.params + "\n" + fn.body
            if not _common.AMOUNT_HINT.search(hay):
                continue  # no evidence this handler moves value at all
            if _common.references_outputs(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"spend handler on validator '{fn.validator}' moves value "
                    f"but never inspects self.outputs; funds can be redirected"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = MissingValueCheck()
register(DETECTOR)
