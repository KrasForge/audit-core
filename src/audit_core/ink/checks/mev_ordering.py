"""Detector: MEV / ordering — slippage & deadline (#637).

A swap/trade message that takes neither a minimum-output (slippage) bound nor a
deadline can be sandwiched: a searcher reorders around it and the caller receives
an arbitrarily bad price. This flags a swap-like message whose parameters and
body mention no ``min_out``/slippage bound and no ``deadline``.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "mev-ordering"

_SWAP_FN = re.compile(r"(?i)swap|trade|exchange|\bbuy\b|\bsell\b")
_PROTECTION = re.compile(
    r"(?i)min_out|min_amount|minimum|min_received|slippage|amount_out_min|deadline|expiry|valid_until"
)


class MevOrdering:
    id = "ink.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if not _SWAP_FN.search(m.group("name")):
                    continue
                params = m.group("params") or ""
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if _PROTECTION.search(params) or _PROTECTION.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"swap message '{m.group('name')}' has no min-output/slippage "
                        f"bound or deadline; exposed to MEV sandwiching"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
