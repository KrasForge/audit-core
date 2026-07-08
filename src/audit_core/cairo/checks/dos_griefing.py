"""Detector: DoS & griefing via unbounded loops (#570).

Every Starknet transaction has a step limit. A loop whose iteration count is
driven by an attacker-growable length (a storage array's ``.len()`` / a
``Vec``) can be pushed past the step limit, bricking the function and any state
it gates. A bounded batch (an ``assert(count <= MAX, ...)`` or a caller-supplied
window) clears it.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "dos-griefing"

_LOOP = re.compile(r"\bloop\b|\bwhile\b")
_UNBOUNDED = re.compile(r"\.len\s*\(\)|Vec<|LegacyMap[^;]*len|storage.*len")
_BOUND_GUARD = re.compile(
    r"(?i)assert\([^;]*<=|assert\([^;]*<[^=]|MAX_|batch|<=\s*\d+|\bstart\b.*\bcount\b"
)


class DosGriefing:
    id = "cairo.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _LOOP.search(fn.body):
                continue
            if not _UNBOUNDED.search(fn.body):
                continue
            if _BOUND_GUARD.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.5,
                message=(
                    f"'{fn.name}' loops over an unbounded, growable length; it can "
                    f"exceed the Starknet step limit (griefing DoS)"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
