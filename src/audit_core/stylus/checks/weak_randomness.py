"""Detector: weak / manipulable randomness.

A "random" outcome (winner pick, shuffle, lottery draw) derived from a
block-level value (``block::timestamp()``, ``block::number()``, a blockhash) is
not random at all: Arbitrum's sequencer/validator can observe or nudge that
value before the transaction lands, and a caller can simulate the outcome and
abort when it is unfavourable. We flag a function that both looks like it makes
a randomness-driven decision and reads a block-level entropy source, with no
VRF / commit-reveal marker to indicate the weak source is only a fallback.
"""

from __future__ import annotations

import re

from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "weak-randomness"

_RANDOM_USE = re.compile(
    r"\b(random|rand|shuffle|lottery|winner|jackpot|draw_\w*|pick_\w*)\b",
    re.IGNORECASE,
)
_WEAK_ENTROPY = re.compile(
    r"block::timestamp\(\)|block::number\(\)|blockhash|block_hash|\.timestamp\(\)|"
    r"\bnow\(\)",
    re.IGNORECASE,
)
_STRONG_SOURCE = re.compile(
    r"\bvrf\b|chainlink|drand|commit_reveal|commit\w*hash|\breveal\w*|"
    r"secure_random|randomness_beacon",
    re.IGNORECASE,
)


class WeakRandomness:
    id = "stylus.weak-randomness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _RANDOM_USE.search(fn.body):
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
                    f"manipulable block value (timestamp/number/hash) with no "
                    f"VRF/commit-reveal"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
