"""Detector: emergency pause & liveness (#597).

A pause / circuit-breaker is only safe if it cannot trap user funds: gating the
*withdraw* / *exit* path on a pause flag means an admin (or a bug that sets the
flag) can permanently lock depositors out of their own funds. Pause should stop
deposits and risky actions, never withdrawals. This detector flags a
withdraw / exit / redeem handler whose body checks a pause flag.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "emergency-pause"

_EXIT = re.compile(r"(?i)withdraw|redeem|\bexit\b|unstake|unbond|claim")
_PAUSE = re.compile(r"(?i)\bpaused\b|is_paused|\bhalted\b|circuit_breaker|PAUSED\b")


class EmergencyPause:
    id = "cosmwasm.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not _EXIT.search(name):
                    continue
                if not _PAUSE.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{name}' gates a withdraw/exit path on a pause flag; a "
                        f"paused contract can trap user funds (liveness risk)"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = EmergencyPause()
register(DETECTOR)
