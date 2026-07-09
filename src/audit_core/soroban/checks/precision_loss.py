"""Detector: precision loss via truncating cast.

Sibling of ``unchecked-arithmetic`` (raw ``+``/``-``/``*`` overflow) and
``rounding-direction`` (truncating division): this one targets a narrowing
``as uN``/``as iN`` cast applied to an amount-like value. Soroban token
amounts are conventionally ``i128`` (the SEP-41 token interface), and casting
one down to a narrower width (``as u64``, ``as i32``, ...) silently drops the
high bits instead of panicking or saturating - a value that overflows the
target width wraps to a small (or zero) amount instead of surfacing an
error. The safe form is a checked ``try_from``/``try_into`` that surfaces the
overflow instead of hiding it.

The amount-hint is defined locally since the Soroban ``_common`` module does
not export one (matching the convention already used by
``rounding_direction.py``).
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "precision-loss"

_AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|price|fee|"
    r"deposit|withdraw|stake|reward|liquidity|collateral|value|rate)\w*",
    re.IGNORECASE,
)
_CAST = re.compile(r"\bas\s+(?:u|i)(?:8|16|32|64|128)\b")
_CHECKED = re.compile(r"try_from|try_into|TryFrom|TryInto")


class PrecisionLoss:
    id = "soroban.precision-loss"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, raw in enumerate(sf.text.splitlines(), start=1):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if not _CAST.search(code):
                    continue
                if not _AMOUNT_HINT.search(code):
                    continue
                if _CHECKED.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "truncating integer cast ('as u../as i..') on an "
                        "amount-like value; use a checked try_from/try_into "
                        "to avoid silently wrapping a value that overflows "
                        "the target width"
                    ),
                    file=sf.path,
                    line=i,
                ))
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
