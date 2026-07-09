"""Detector: MEV / ordering / slippage & deadline (#725, common-core parity).

A swap or trade that executes without a minimum-output / slippage bound or a
deadline can be sandwiched or executed at a stale price. We flag swap-shaped
functions that carry neither a slippage bound nor a deadline.

Structurally mirrors the rust_wasm / cosmwasm siblings, tuned for the Soroban
``#[contractimpl]`` function model.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP = re.compile(
    r"\bswap\b|\btrade\b|\bexchange\b|swap_exact|get_amount_out|do_swap|"
    r"execute_swap",
    re.IGNORECASE,
)
_PROTECTION = re.compile(
    r"min_out|min_amount|minimum_out|amount_out_min|min_return|min_shares|"
    r"slippage|\bdeadline\b|\bexpiry\b|expires_at|valid_until|expiration",
    re.IGNORECASE,
)


class MevOrdering:
    id = "soroban.mev-ordering"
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
                    f"bound or a deadline; it can be sandwiched"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
