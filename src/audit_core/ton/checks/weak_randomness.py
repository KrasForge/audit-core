"""Detector: weak / manipulable randomness (#741).

A "random" outcome (winner pick, shuffle, lottery draw, prize allocation)
derived from TON's own PRNG primitives (``rand()``/``randomize()``) or from a
block-level/message-level value (``now()``, ``cur_lt()``) is not random at
all: TON's PRNG seed is reseeded from the current transaction's logical time
and the validator producing the block chooses both the seed and the ordering
of transactions inside it, so a validator can bias the outcome and a caller
can simulate it and abort when it is unfavourable. We flag a function that
both looks like it makes a randomness-driven decision and reads one of these
manipulable sources, with no VRF/commit-reveal marker to indicate the weak
source is only a fallback.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "weak-randomness"

_RANDOM_USE = re.compile(
    r"\b(random\w*|rand|shuffle|lottery|winner|jackpot|prize|draw_\w*|pick_\w*)\b",
    re.IGNORECASE,
)
_WEAK_ENTROPY = re.compile(
    r"\brandom\s*\(\s*\)|\brand\s*\(|\brandomize\w*\s*\(|\bnow\s*\(\s*\)|"
    r"\bcur_lt\s*\(\s*\)",
    re.IGNORECASE,
)
_STRONG_SOURCE = re.compile(
    r"\bvrf\b|chainlink|drand|commit_reveal|commit\w*hash|\breveal\w*|"
    r"secure_random|randomness_beacon",
    re.IGNORECASE,
)


class WeakRandomness:
    id = "ton.weak-randomness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.name + "\n" + fn.body
            if not _RANDOM_USE.search(hay):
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
                    f"manipulable source (rand/randomize/now/cur_lt) with no "
                    f"VRF/commit-reveal; TON's PRNG seed and transaction "
                    f"ordering are validator-controlled"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
