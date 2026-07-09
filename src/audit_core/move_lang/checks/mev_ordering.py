"""Detector: MEV / ordering / slippage & deadline (#616).

A swap that accepts no minimum-output and no deadline is a sandwich magnet: the
executed price and the execution time are both left to whoever orders the
transaction. A swap/trade entry must take a ``min_out`` (slippage bound) and a
``deadline`` and enforce them.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP_NAME = re.compile(r"swap|trade|exchange|remove_liquidity")
_SLIPPAGE = re.compile(
    r"min_out|min_amount|amount_out_min|min_received|min_amount_out|slippage|"
    r"minimum|deadline|expiry|expire"
)


class MevOrdering:
    id = "move.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                mods = m.group("mods") or ""
                if "public" not in mods and "entry" not in mods:
                    continue
                if not _SWAP_NAME.search(m.group("name")):
                    continue
                scope = m.group("params") + " " + body
                if _SLIPPAGE.search(scope):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"swap '{m.group('name')}' has no min-out (slippage) or deadline "
                        f"parameter; exposed to sandwich/MEV"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
