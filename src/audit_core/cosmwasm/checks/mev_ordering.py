"""Detector: MEV / ordering / slippage & deadline (#608).

A swap that does not bound the received amount (``min_out`` / ``minimum_receive``
/ ``max_spread``) can be sandwiched, and one without a ``deadline`` / ``timeout``
can be held and executed at a worse price. This detector flags a swap handler
whose body has neither a slippage bound nor a deadline check.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP = re.compile(r"(?i)\bswap\b|simulate_swap|swap_exact")
_PROTECT = re.compile(
    r"(?i)min_out|minimum_receive|min_return|min_amount_out|slippage|max_spread|"
    r"belief_price|deadline|expiry|expires|timeout|valid_until"
)


class MevOrdering:
    id = "cosmwasm.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not (_SWAP.search(name) or _SWAP.search(body)):
                    continue
                if _PROTECT.search(name) or _PROTECT.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{name}' performs a swap with no slippage bound "
                        f"(min_out/max_spread) or deadline; sandwichable"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
