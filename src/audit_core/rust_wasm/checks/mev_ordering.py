"""Detector: MEV / ordering / slippage & deadline (#632).

A swap or trade that executes without a minimum-output / slippage bound or a
deadline can be sandwiched or executed at a stale price. We flag swap-shaped
functions that carry neither a slippage bound nor a deadline.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP = re.compile(
    r"\bswap\b|\btrade\b|\bexchange\b|execute_swap|get_amount_out|"
    r"swap_exact|do_swap",
    re.IGNORECASE,
)
_PROTECTION = re.compile(
    r"min_out|min_amount|minimum_out|amount_out_min|min_return|slippage|"
    r"\bdeadline\b|\bexpiry\b|expires_at|valid_until",
    re.IGNORECASE,
)


class MevOrdering:
    id = "rust_wasm.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.name + "\n" + fn.params + "\n" + fn.body
            if not _SWAP.search(hay):
                continue
            if _PROTECTION.search(hay):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' performs a swap without a min-output/slippage "
                    f"bound or a deadline"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
