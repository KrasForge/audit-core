"""Detector: redeemer/datum type confusion via raw Data (#741).

A handler parameter typed as the opaque ``Data`` (rather than a concrete
record/sum type) receives no compiler-enforced shape check at all: Aiken
accepts whatever CBOR the transaction carries and hands it to the handler
as-is. The documented safe pattern is an ``expect <typed> = <raw>`` soft-cast,
which aborts if the on-chain bytes do not actually match the expected
constructor before any field of it is used. A handler that uses a raw
``Data`` parameter without such a cast trusts the redeemer/datum's shape
implicitly; if the same validator is reached with an unexpected shape (a
different constructor from a shared enum, or a value crafted by an attacker
who knows the parameter is never soft-cast), field access can read the wrong
bytes as if they were the expected type. We flag a handler that uses a raw
``Data`` parameter with no ``expect ... = <name>`` cast anywhere in the body.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "redeemer-datum-confusion"

_RAW_DATA_TYPE = "Data"


class RedeemerDatumConfusion:
    id = "cardano.redeemer-datum-confusion"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            for name, ty in _common.params(fn):
                if ty != _RAW_DATA_TYPE:
                    continue
                if name not in fn.body:
                    continue  # unused parameter: not this detector's concern
                cast_re = re.compile(rf"\bexpect\b[^\n]*=\s*{re.escape(name)}\b")
                if cast_re.search(fn.body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"{fn.purpose} handler on validator '{fn.validator}' "
                        f"uses raw untyped parameter '{name}' (Data) with no "
                        f"expect-cast to a concrete type before use; a "
                        f"mismatched datum/redeemer shape is not caught"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=f"{fn.validator}.{fn.name}",
                ))
        return findings


DETECTOR = RedeemerDatumConfusion()
register(DETECTOR)
