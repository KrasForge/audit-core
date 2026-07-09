"""Detector: rounding / precision direction.

Integer division truncates toward zero. When a contract computes an amount the
user receives (or shares minted) with plain division, truncation can favour the
user and be farmed. We flag amount-like division with no explicit rounding
correction (``div_ceil``, ``mul_div``, ``+ denom - 1`` …).

Mirrors the rust_wasm rounding detector; the amount-hint is defined locally
since the Soroban ``_common`` module does not export one.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "rounding-direction"

_AMOUNT_HINT = re.compile(
    r"\b(amount|balance|supply|total|reserve|debt|shares|assets|price|fee|"
    r"deposit|withdraw|stake|reward|liquidity|collateral|value|rate)\w*",
    re.IGNORECASE,
)
_DIVISION = re.compile(r"/\s*[A-Za-z0-9_.\(]")
_ROUND_CORRECTED = re.compile(
    r"div_ceil|checked_div_ceil|round_up|ceil|floor|mul_div|\.round\(|"
    r"\+\s*\w[\w.]*\s*-\s*1|muldiv",
    re.IGNORECASE,
)


class RoundingDirection:
    id = "soroban.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _ROUND_CORRECTED.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                code = _common.strip_literals(line)
                if not _DIVISION.search(code):
                    continue
                if not _AMOUNT_HINT.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' divides amount-like values with no explicit "
                        f"rounding direction; truncation may favour the user"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=fn.name,
                ))
                break
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
