"""Detector: unchecked integer arithmetic.

Sway integers support ``checked_add``/``checked_sub``/``checked_mul`` (and
``saturating_``/``wrapping_`` variants); raw ``+``/``-``/``*`` on amount-like
values with no such guard is a lead worth flagging regardless of the FuelVM's
own arithmetic-trap semantics. This reuses the shared Rust-family overflow scan
(:mod:`audit_core.rust_wasm.overflow`), whose signal -- amount-like operand
names paired with a bare arithmetic operator -- is language-agnostic, and tags
hits with the Sway taxonomy.
"""

from __future__ import annotations

from audit_core.rust_wasm.overflow import scan_sources
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "unchecked-arithmetic"


class UncheckedArithmetic:
    id = "sway.unchecked-arithmetic"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        hits = scan_sources([(sf.path, sf.text) for sf in ctx.sources])
        return [
            Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.5,
                message=(
                    f"unchecked '{h.operator}' on an amount-like value; use "
                    f"checked_/saturating_ math"
                ),
                file=h.file,
                line=h.line,
            )
            for h in hits
        ]


DETECTOR = UncheckedArithmetic()
register(DETECTOR)
