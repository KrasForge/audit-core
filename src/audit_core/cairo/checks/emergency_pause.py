"""Detector: emergency / pause & liveness (#584).

A pause switch is meant to stop *inflows* in an emergency, not to trap user
funds. When a withdraw / redeem / exit path is itself gated behind a
``when_not_paused`` / ``assert(!paused)`` check, an admin (or a compromised
guardian) who pauses the contract bricks every user's exit. This detector flags
a withdrawal-style function whose body is gated by a pause flag.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "emergency-pause"

_WITHDRAW_FN = re.compile(r"(?i)withdraw|redeem|exit|unstake|claim|emergency")
_PAUSE_GATE = re.compile(
    r"(?i)assert\([^;]*paused|when_not_paused|assert_not_paused|!\s*self\.paused"
)


class EmergencyPause:
    id = "cairo.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _WITHDRAW_FN.search(fn.name):
                continue
            if not _PAUSE_GATE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' is a withdrawal path gated by a pause flag; pausing "
                    f"can brick user exits (liveness/trapped funds)"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = EmergencyPause()
register(DETECTOR)
