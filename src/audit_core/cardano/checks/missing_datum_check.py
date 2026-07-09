"""Detector: missing continuing-output datum check.

A state-machine validator (an escrow, a vesting schedule, an order book entry)
that re-locks value at the same script address must validate *both* halves of
the continuing UTXO: its value (covered by the missing-value-check detector)
and its datum, which encodes the next state. A validator that inspects
``self.outputs`` -- so it does police where the value goes -- but never reads
an output's ``.datum`` lets an attacker keep the value check happy while
rewriting the state the datum encodes (e.g. resetting a counter, changing an
owner field, or replaying a completed step) on every transition. We flag
``spend`` handlers that reference ``self.outputs`` but never access an
output's ``.datum`` field.
"""

from __future__ import annotations

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "missing-datum-check"


class MissingDatumCheck:
    id = "cardano.missing-datum-check"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "spend":
                continue
            if not _common.references_outputs(fn.body):
                continue
            if _common.OUTPUT_DATUM_RE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"spend handler on validator '{fn.validator}' checks "
                    f"continuing output value but never inspects its .datum; "
                    f"the next state can be rewritten by the attacker"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = MissingDatumCheck()
register(DETECTOR)
