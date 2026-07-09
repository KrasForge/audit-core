"""Detector: weak / manipulable randomness (#736).

A "random" outcome (winner pick, shuffle, lottery draw) derived from a
block-level value is not random at all: FuelVM block producers control (or can
observe ahead of finalization) ``std::block::height()``/``std::block::
timestamp()``, so a caller can simulate the outcome and abort when it is
unfavourable, or a block producer can bias it. We flag a function that both
looks like it makes a randomness-driven decision and reads a block-level
entropy source, with no VRF/commit-reveal marker to indicate the weak source
is only a fallback.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "weak-randomness"

_RANDOM_USE = re.compile(
    r"\b(random|rand|shuffle|lottery|winner|jackpot|draw_\w*|pick_\w*)\b",
    re.IGNORECASE,
)
_WEAK_ENTROPY = re.compile(
    r"(?:std\s*::\s*)?block\s*::\s*(?:height|timestamp)\s*\(\s*\)|"
    r"\b(?:height|timestamp|block_height)\s*\(\s*\)",
    re.IGNORECASE,
)
_STRONG_SOURCE = re.compile(
    r"\bvrf\b|chainlink|drand|commit_reveal|commit\w*hash|\breveal\w*|"
    r"secure_random|randomness_beacon",
    re.IGNORECASE,
)


class WeakRandomness:
    id = "sway.weak-randomness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _RANDOM_USE.search(fn.name + "\n" + fn.body):
                continue
            if not _WEAK_ENTROPY.search(fn.body):
                continue
            if _STRONG_SOURCE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' derives a randomness-driven outcome from a "
                    f"manipulable block value (height/timestamp) with no "
                    f"VRF/commit-reveal"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
