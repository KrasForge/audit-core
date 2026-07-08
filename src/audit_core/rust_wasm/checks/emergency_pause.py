"""Detector: emergency / pause & liveness (#628).

A contract that moves funds but ships no pause / guardian / circuit-breaker
mechanism cannot be stopped when an exploit is in progress. We flag a contract
that has fund-moving entrypoints yet no pause mechanism anywhere in its source.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding
from audit_core.rust_wasm import source

_CATEGORY = "emergency-pause"

_FUND_MOVING = re.compile(
    r"\.transfer\(|\.transfer_from\(|\.send\(|\bwithdraw\b|\bpayout\b|"
    r"\.pay\(|transferred_value|\.withdraw_to\(",
)
_PAUSE_MECHANISM = re.compile(
    r"\bpaused?\b|when_not_paused|\bguardian\b|emergency|circuit_breaker|"
    r"\bhalt(ed)?\b|is_frozen|\bfrozen\b|kill_switch",
    re.IGNORECASE,
)


class EmergencyPause:
    id = "rust_wasm.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = source.joined_text(ctx.sources)
        if _PAUSE_MECHANISM.search(text):
            return []
        # Report at the first fund-moving function, if any.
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
