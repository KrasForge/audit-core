"""Detector: weak / manipulable randomness.

A "random" outcome (winner pick, shuffle, lottery draw) derived from one of
Soroban's block-level entropy sources - ``env.ledger().timestamp()`` (the
ledger close time) or ``env.ledger().sequence()`` (the ledger sequence
number) - is not random at all: both values are visible before the
transaction lands, and for the still-open ledger they are influenced by the
very network members deciding whether/when to close it. A caller can
simulate the outcome locally against the pending ledger and simply abort a
call whose result it dislikes (or, for a contract-to-contract flow, retry
until a favourable ledger). We flag a function that both looks like it makes
a randomness-driven decision and reads one of these ledger-derived entropy
sources, with no VRF / commit-reveal marker to show the weak source is only
a fallback.

Distinct from ``oracle-validation`` (staleness of an external price feed)
and ``signature-safety`` (replay of a signed message): this is about the
*source* of randomness backing a decision, not a feed or a signature.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "weak-randomness"

_RANDOM_USE = re.compile(
    r"\b(random|rand|shuffle|lottery|winner|jackpot|draw_\w*|pick_\w*)\b",
    re.IGNORECASE,
)
_WEAK_ENTROPY = re.compile(
    r"\.\s*ledger\s*\(\s*\)\s*\.\s*(?:timestamp|sequence)\s*\(\s*\)",
)
_STRONG_SOURCE = re.compile(
    r"\bvrf\b|commit_reveal|commit\w*hash|\breveal\w*|secure_random|"
    r"randomness_beacon|drand|chainlink",
    re.IGNORECASE,
)


class WeakRandomness:
    id = "soroban.weak-randomness"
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
                    f"'{fn.name}' derives a randomness-driven outcome from "
                    f"ledger timestamp/sequence entropy with no VRF/"
                    f"commit-reveal"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
