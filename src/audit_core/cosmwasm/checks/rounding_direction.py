"""Detector: rounding / precision direction (#583).

In a vault or AMM, a division that computes shares to mint, or an amount to pay
out, must round in the *protocol's* favor (down for shares minted / assets paid,
up for debt owed). A division with no explicit rounding direction defaults
however the type happens to round and often favors the user, leaking value over
many calls. This detector flags a share/payout computation that divides with no
explicit floor / ceil rounding call.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "rounding-direction"

_CONTEXT = re.compile(r"(?i)shares?|mint|payout|redeem|withdraw|assets_out|amount_out")
_DIVIDE = re.compile(r"[\w)]\s*/\s*[\w(]|checked_div|multiply_ratio")
_ROUND = re.compile(
    r"floor|ceil|round|to_uint_floor|to_uint_ceil|RoundUp|RoundDown|"
    r"checked_div_ceil|div_ceil"
)


class RoundingDirection:
    id = "cosmwasm.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                code = "\n".join(_common.strip_literals(ln) for ln in body.splitlines())
                if not _CONTEXT.search(name) and not _CONTEXT.search(code):
                    continue
                if not _DIVIDE.search(code):
                    continue
                if _ROUND.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{name}' divides to compute shares/payout with no explicit "
                        f"rounding direction; rounding may favor the user"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
