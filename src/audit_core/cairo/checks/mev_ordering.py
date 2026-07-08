"""Detector: MEV / ordering / slippage & deadline (#590).

A swap that accepts no minimum-output (slippage) bound lets a sequencer or a
sandwich attacker execute it at an arbitrarily bad price; a missing deadline
lets a pending swap be held and executed later under worse conditions. This
detector flags a swap-style function that enforces neither a min-out slippage
bound nor a deadline.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP_FN = re.compile(r"(?i)swap|exact_input|exact_output|trade|amount_out")
_SLIPPAGE = re.compile(
    r"(?i)min_out|min_amount_out|amount_out_min|min_received|slippage|>=\s*min"
)
_DEADLINE = re.compile(r"(?i)deadline|expir|block_timestamp\s*<=|<=\s*deadline")


class MevOrdering:
    id = "cairo.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            hay = fn.name + "\n" + fn.body
            if not _SWAP_FN.search(hay):
                continue
            has_slip = bool(_SLIPPAGE.search(fn.body) or _SLIPPAGE.search(fn.params))
            has_deadline = bool(_DEADLINE.search(fn.body) or _DEADLINE.search(fn.params))
            if has_slip and has_deadline:
                continue
            missing = []
            if not has_slip:
                missing.append("min-out/slippage")
            if not has_deadline:
                missing.append("deadline")
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' is a swap with no {' and no '.join(missing)} "
                    f"protection (MEV / sandwich exposure)"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
