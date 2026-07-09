"""Detector: emergency / pause & liveness (#609).

A pause switch is a safety feature on the *entry* side, but gating the withdraw /
redeem / exit path behind it hands the guardian the power to freeze user funds
indefinitely — a liveness (and custody) risk. Withdrawal paths should stay live;
pause belongs on deposits and state-changing admin actions, not on the exit.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "emergency-pause"

_EXIT_NAME = re.compile(r"withdraw|redeem|unstake|exit|claim|cash_out")
_PAUSE_REF = re.compile(
    r"\bpaused\b|is_paused|assert_not_paused|when_not_paused|\bpause\b|frozen|is_frozen"
)


class EmergencyPause:
    id = "move.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                if not _EXIT_NAME.search(m.group("name")):
                    continue
                if not _PAUSE_REF.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"withdrawal path '{m.group('name')}' is gated by a pause flag; "
                        f"a guardian can freeze user funds (liveness risk)"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = EmergencyPause()
register(DETECTOR)
