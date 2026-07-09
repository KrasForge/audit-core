"""Detector: MEV / missing slippage (minimum-received) bound.

A swap/order/trade validator settles a trade by moving value into a payout
output, but the *transaction* -- including how much the receiver ends up with
after the pool's own price moves -- is assembled by whoever submits it, not by
the validator. If a swap-shaped ``spend`` handler constrains the payout amount
only with a bare positivity/existence check and never binds it to a
caller-specified **minimum received** (a ``min_receive``/``min_out``/slippage
bound, i.e. a ``>=`` against the out amount), a block producer or a sandwiching
bot can reorder/insert transactions so the trader receives far less than
intended while every structural check still passes. We flag ``spend`` handlers
whose validator/handler/datum reads as a swap (``swap``/``order``/``trade``/
``dex``/``exchange`` or an ``amount_out``-shaped field) and which read a value
quantity off the outputs but carry no minimum-received / slippage bound.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "mev-ordering"

# Evidence this validator settles a swap/order/trade (name, handler, or a
# datum/redeemer field naming an out/received amount).
_SWAP_SHAPE = re.compile(
    r"\b(?:swap|order|trade|dex|exchange)\w*"
    r"|amount_out|out_amount|amount_received|received_amount|min_receive|min_out",
    re.IGNORECASE,
)
# A value quantity actually read off an output -- the payout the trader receives.
_VALUE_READ = re.compile(
    r"assets\.lovelace_of\s*\(|value\.lovelace_of\s*\(|"
    r"assets\.quantity_of\s*\(|value\.quantity_of\s*\(",
    re.IGNORECASE,
)
# A minimum-received / slippage bound: a named bound field or an inequality
# (``>=``/``<=``) that could pin the received amount to a floor.
_SLIPPAGE_BOUND = re.compile(
    r"min_receive|min_out|minimum|slippage|>=|<=",
    re.IGNORECASE,
)


class MevOrdering:
    id = "cardano.mev-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            if fn.purpose != "spend":
                continue
            hay = fn.validator + "\n" + fn.params + "\n" + fn.body
            if not _SWAP_SHAPE.search(hay):
                continue
            if not _common.references_outputs(fn.body):
                continue  # not evidently moving a payout output
            if not _VALUE_READ.search(fn.body):
                continue  # does not constrain a payout amount at all
            if _SLIPPAGE_BOUND.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.4,
                message=(
                    f"spend handler on validator '{fn.validator}' settles a "
                    f"swap/order payout with no minimum-received / slippage "
                    f"bound (>= against the out amount); the trade can be "
                    f"sandwiched or reordered for value extraction"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = MevOrdering()
register(DETECTOR)
