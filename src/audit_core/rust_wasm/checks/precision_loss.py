"""Detector: precision loss via truncating cast (#732).

Sibling of ``arithmetic-overflow`` (raw ``+``/``-``/``*``) and
``rounding-direction`` (truncating division): this one targets a narrowing
``as uN``/``as iN`` cast applied to an amount-like value. A truncating cast
silently drops the high bits instead of panicking or saturating, so an
attacker who can push the pre-cast value above the target width can make the
cast wrap to a small (or zero) amount. The safe form is a checked
``try_from``/``try_into`` that surfaces the overflow instead of hiding it.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "precision-loss"

_CAST = re.compile(r"\bas\s+(?:u|i)(?:8|16|32|64|128)\b")
_CHECKED = re.compile(r"try_from|try_into|TryFrom|TryInto")


class PrecisionLoss:
    id = "rust_wasm.precision-loss"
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
                if not _common.AMOUNT_HINT.search(code):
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
                        "amount-like value; use a checked try_from/try_into to "
                        "avoid silently wrapping a value that overflows the "
                        "target width"
                    ),
                    file=sf.path,
                    line=i,
                ))
        return findings


DETECTOR = PrecisionLoss()
register(DETECTOR)
