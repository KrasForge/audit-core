"""Detector: weak / manipulable on-chain randomness.

A lottery/raffle/draw validator that decides a winner from a value the
transaction author (or a colluding block producer) can influence is not random
at all. On Cardano there is no VRF or block hash available inside a validator;
the only "entropy"-shaped values a handler can read -- the transaction's
``validity_range``/``interval_start``, a slot or posix-time field, its own
``own_ref``, or a spent input's tx hash -- are all either chosen or grindable by
whoever builds the transaction, so an attacker can keep re-submitting until the
draw favours them. The safe pattern is a commit-reveal scheme (a hash committed
ahead of time, revealed with a salt) or an off-chain VRF proof verified in the
validator. We flag winner/lottery/raffle/shuffle/draw-shaped handlers that
derive an outcome from a manipulable on-chain source with no commit-reveal / VRF
marker anywhere in the body.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "weak-randomness"

# This validator picks a winner / runs a draw.
_RANDOM_SHAPE = re.compile(
    r"\b(?:winner|lottery|raffle|shuffle|jackpot|random\w*|draw)\b",
    re.IGNORECASE,
)
# A manipulable on-chain "entropy" source a validator might (wrongly) draw from.
_MANIPULABLE_SOURCE = re.compile(
    r"validity_range|interval_start|\bslot\b|posix_?time|own_ref|"
    r"tx_hash|transaction_id|\.hash\b",
    re.IGNORECASE,
)
# A commit-reveal / VRF marker that makes the outcome unforgeable.
_COMMIT_REVEAL = re.compile(r"\b(?:commit|reveal|vrf)\w*", re.IGNORECASE)
_SALT = re.compile(r"\bsalt\b", re.IGNORECASE)
_HASH = re.compile(r"\bhash\w*", re.IGNORECASE)


def _has_commit_reveal(body: str) -> bool:
    if _COMMIT_REVEAL.search(body):
        return True
    return bool(_SALT.search(body) and _HASH.search(body))


class WeakRandomness:
    id = "cardano.weak-randomness"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            hay = fn.validator + "\n" + fn.name + "\n" + fn.body
            if not _RANDOM_SHAPE.search(hay):
                continue
            if not _MANIPULABLE_SOURCE.search(fn.body):
                continue  # no manipulable entropy source in scope
            if _has_commit_reveal(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' derives "
                    f"a draw/winner from a transaction-manipulable source "
                    f"(validity_range / slot / own_ref / tx hash) with no "
                    f"commit-reveal or VRF; the outcome can be ground by the "
                    f"transaction author"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = WeakRandomness()
register(DETECTOR)
