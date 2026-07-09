"""Detector: denial of service & griefing.

Iterating over a caller-controlled collection with no upper bound lets an
attacker grow the input until the transaction exceeds the Soroban resource
budget, bricking the entrypoint for everyone. We flag loops with no length /
bound guard.

Mirrors the rust_wasm DoS detector, tuned for soroban_sdk ``Vec`` iteration.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "dos-griefing"

_LOOP = re.compile(r"\bfor\b[^\n]*\bin\b|\bwhile\b|\.iter\(\)|\.for_each\(")
_BOUND = re.compile(
    r"len\(\)\s*[<>]=?|\.take\(|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bbatch\b|"
    r"panic_with_error|require[^)]*len|assert[^)]*len|\.count\(\)\s*[<>]",
    re.IGNORECASE,
)


class DosGriefing:
    id = "soroban.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _LOOP.search(fn.body):
                continue
            if _BOUND.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' iterates over caller-controlled input with no "
                    f"length bound (DoS/griefing risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
