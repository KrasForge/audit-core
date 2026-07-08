"""Detector: emergency / pause & liveness (#635).

A pause switch that also gates user *withdrawals* lets an admin (or a compromised
key) freeze user funds indefinitely — the pause bricks the exit path rather than
just halting new risk. This flags a withdraw/redeem/claim message whose body is
gated by a ``paused``/``when_not_paused`` check.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "emergency-pause"

_EXIT_FN = re.compile(r"(?i)withdraw|redeem|claim|unstake|exit")
_PAUSE_GATE = re.compile(r"(?i)self\.paused|when_not_paused|not_paused|!\s*self\.paused|is_paused")


class EmergencyPause:
    id = "ink.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if not _EXIT_FN.search(m.group("name")):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _PAUSE_GATE.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"withdrawal message '{m.group('name')}' is gated by a pause "
                        f"switch; a pause can brick user exits (trapped funds)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = EmergencyPause()
register(DETECTOR)
