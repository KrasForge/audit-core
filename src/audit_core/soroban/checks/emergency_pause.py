"""Detector: emergency / pause & liveness.

A contract that moves funds but ships no pause / guardian / circuit-breaker
mechanism cannot be stopped when an exploit is in progress. We flag a contract
that has fund-moving entrypoints yet no pause mechanism anywhere in its source.

Mirrors the rust_wasm emergency-pause detector, tuned for soroban_sdk token and
pause idioms.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "emergency-pause"

_FUND_MOVING = re.compile(
    r"\.transfer(_from)?\(|\.withdraw|\bpayout\b|\.pay\(|\.mint\(|\.burn(_from)?\(|"
    r"\.clawback\(",
)
_PAUSE_MECHANISM = re.compile(
    r"\bpaused?\b|is_paused|when_not_paused|require_not_paused|\bguardian\b|"
    r"emergency|circuit_breaker|\bhalt(ed)?\b|is_frozen|\bfrozen\b|kill_switch",
    re.IGNORECASE,
)


class EmergencyPause:
    id = "soroban.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = "\n".join(sf.text for sf in ctx.sources)
        if _PAUSE_MECHANISM.search(text):
            return []
        for fn in _common.functions(ctx):
            if _FUND_MOVING.search(fn.body):
                return [Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "contract moves funds but has no pause / guardian / "
                        "circuit-breaker mechanism"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = EmergencyPause()
register(DETECTOR)
