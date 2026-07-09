"""Detector: transaction ordering / priority-fee MEV (#562).

A swap / trade handler that takes no minimum-output (slippage) parameter, and no
deadline / slot bound, can be sandwiched: a searcher reorders the transaction
and extracts the entire price move. Swap-like instruction handlers should accept
a ``min_amount_out`` / ``slippage`` and a ``deadline`` / slot bound.
"""

from __future__ import annotations

import re

from audit_core.solana.checks import _common
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP_NAME = re.compile(r"swap|trade|exchange|convert", re.IGNORECASE)
_SLIPPAGE_ARG = re.compile(
    r"min_amount_out|minimum_amount_out|min_out|amount_out_min|slippage|deadline"
    r"|min_received|max_slippage",
    re.IGNORECASE,
)


class MevOrdering:
    id = "solana.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.instructions(ctx):
            if not _SWAP_NAME.search(fn.name):
                continue
            if _SLIPPAGE_ARG.search(fn.args):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.5,
                message=(
                    f"swap handler '{fn.name}' has no min-out / slippage or "
                    f"deadline parameter; it can be sandwiched"
                ),
                file=fn.file,
                line=fn.line,
                instruction=fn.name,
            ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
