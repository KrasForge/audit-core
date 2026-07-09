"""Detector: unbounded validity range.

A datum or redeemer that carries a deadline-shaped field (an auction end, a
vesting cliff, an escrow expiry) is only meaningful if the validator actually
compares it against the spending transaction's ``validity_range`` -- the one
piece of "current time" a validator can trust, since Plutus has no wall clock.
A validator that stores a deadline but never reads ``self.validity_range`` at
all enforces nothing: the time constraint exists in the data model but not in
the logic, so the deadline can be ignored entirely (spent early, or after
"expiry", however the attacker prefers). We flag handlers with a deadline hint
and no ``validity_range`` reference anywhere in the body.
"""

from __future__ import annotations

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "unbounded-validity-range"


class UnboundedValidityRange:
    id = "cardano.unbounded-validity-range"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            hay = fn.params + "\n" + fn.body
            if not _common.DEADLINE_HINT.search(hay):
                continue
            if _common.VALIDITY_RANGE_RE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' carries "
                    f"a deadline-shaped field but never checks self.validity_range; "
                    f"the time constraint is unenforced"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = UnboundedValidityRange()
register(DETECTOR)
