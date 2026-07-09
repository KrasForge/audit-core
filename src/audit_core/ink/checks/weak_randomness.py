"""Detector: weak / manipulable randomness (#736, ports rust_wasm #732).

A "random" outcome (winner pick, shuffle, lottery draw) derived from a
block-level value (timestamp, block number) is not random at all: a
collator/validator can observe or nudge that value before the transaction
lands, and a caller can simulate the outcome off-chain and abort (or refuse
to submit) when it is unfavourable. This flags a message that both looks
like it makes a randomness-driven decision and reads block-level entropy
from ``self.env()``, with no VRF/commit-reveal marker indicating the weak
source is only a fallback.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "weak-randomness"

_RANDOM_USE = re.compile(
    r"\b(random|rand|shuffle|lottery|winner|jackpot|draw|pick)\w*",
    re.IGNORECASE,
)
_WEAK_ENTROPY = re.compile(r"block_timestamp|block_number|\bnow\(\)", re.IGNORECASE)
_STRONG_SOURCE = re.compile(
    r"\bvrf\b|chainlink|drand|commit_reveal|commit\w*hash|\breveal\w*|"
    r"secure_random|randomness_beacon",
    re.IGNORECASE,
)


class WeakRandomness:
    id = "ink.weak-randomness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                haystack = m.group("name") + "\n" + body
                if not _RANDOM_USE.search(haystack):
                    continue
                if not _WEAK_ENTROPY.search(body):
                    continue
                if _STRONG_SOURCE.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"message '{m.group('name')}' derives a randomness-driven "
                        f"outcome from a manipulable block value (timestamp/number) "
                        f"with no VRF/commit-reveal"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
