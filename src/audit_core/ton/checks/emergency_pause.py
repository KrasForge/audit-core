"""Detector: emergency / pause & liveness.

A contract that moves funds but ships no pause / stop mechanism cannot be
stopped when an exploit is in progress. We flag a contract that has
fund-moving entrypoints yet no pause mechanism anywhere in its source.
"""

from __future__ import annotations

import re

from audit_core.ton import source
from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "emergency-pause"

_FUND_MOVING = re.compile(
    r"send_raw_message\s*\(|self\s*\.\s*(?:send|reply|forward)\s*\(|"
    r"\bwithdraw\b|\bpayout\b"
)
_PAUSE_MECHANISM = re.compile(
    r"\bpaused?\b|when_not_paused|\bstopped\b|emergency|circuit_breaker|"
    r"\bhalt(ed)?\b|is_frozen|\bfrozen\b|kill_switch",
    re.IGNORECASE,
)


class EmergencyPause:
    id = "ton.emergency-pause"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = source.joined_text(ctx.sources)
        if _PAUSE_MECHANISM.search(text):
            return []
        # Report at the first fund-moving entrypoint, if any.
        for fn in _common.entry_points(ctx):
            if _FUND_MOVING.search(fn.body):
                return [Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "contract moves funds but has no pause / stop "
                        "mechanism"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = EmergencyPause()
register(DETECTOR)
