"""Detector: denial of service & griefing.

Iterating over a caller-controlled collection with no upper bound (FunC
``repeat``/``while``, Tact ``repeat``/``while``/``foreach``) lets an attacker
grow the input until the call exhausts the transaction's gas limit, reverting
the entrypoint for everyone. We flag loops with no length/bound guard.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "dos-griefing"

_LOOP = re.compile(r"\brepeat\s*\(|\bwhile\s*\(|\bforeach\s*\(")
_BOUND = re.compile(
    r"\.len\(\)\s*[<>]=?|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bbatch\b|"
    r"throw_unless\s*\([^)]*len|require\s*\([^)]*len|assert\s*\([^)]*len",
    re.IGNORECASE,
)


class DosGriefing:
    id = "ton.dos-griefing"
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
                    f"'{fn.name}' iterates over caller-controlled input with "
                    f"no length bound (DoS/griefing risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
