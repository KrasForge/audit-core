"""Detector: double satisfaction.

In the eUTXO model a single transaction can spend many UTXOs at once, each
with its own redeemer. If a validator's checks are phrased only in terms of
"does *a* transaction output pay X" rather than "does *the* output paired with
*this* input pay X", one redeemer's checks can be satisfied by a single
shared output while a second script input (running the same validator logic,
or logic with the same blind spot) is spent for free in the same transaction --
the classic double-satisfaction bug. The mitigation is to first establish how
many of the transaction's inputs share this validator's own credential (via
``self.inputs``/``own_ref`` filtering) and assert there is exactly one, or to
bind the expected output deterministically to this specific input. We flag
``spend`` handlers that inspect outputs (so they do move value) but never
establish the uniqueness of their own script input among ``self.inputs``.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "double-satisfaction"

# Evidence the handler establishes "exactly one input shares my credential":
# a filter/count over self.inputs paired with a uniqueness comparison, or an
# explicit `expect [own_input] = ...` single-element destructure.
_SCRIPT_INPUT_GUARD = re.compile(
    r"list\.(?:filter|count)\s*\(\s*self\.inputs\b"
    r"|list\.length\s*\(\s*list\.filter\s*\(\s*self\.inputs\b"
    r"|expect\s*\[\s*\w+\s*\]\s*=[^=]",
    re.IGNORECASE,
)


class DoubleSatisfaction:
    id = "cardano.double-satisfaction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "spend":
                continue
            if not _common.references_outputs(fn.body):
                continue  # not evidently value-moving
            if _SCRIPT_INPUT_GUARD.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"spend handler on validator '{fn.validator}' checks outputs "
                    f"but never establishes that only one script input shares "
                    f"its credential; a single redeemer may satisfy multiple "
                    f"inputs (double satisfaction)"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = DoubleSatisfaction()
register(DETECTOR)
