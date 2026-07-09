"""Detector: governance / voting-power & flash-loan (#593).

Voting weight taken from a token's *spot* balance (``balance_of`` at vote time)
can be borrowed for a single block via a flash loan, letting an attacker swing a
vote with capital they do not hold. Weight must come from a snapshot / checkpoint
(``get_past_votes`` at a proposal block) or a lock. This detector flags a
vote-casting function that reads a spot balance for its weight.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "governance-flashloan"

_VOTE_FN = re.compile(r"(?i)vote|cast_vote|propose|delegate|governance")
_SPOT_BALANCE = re.compile(r"balance_of\s*\(|balanceOf\s*\(")
_SNAPSHOT = re.compile(
    r"(?i)snapshot|get_past_votes|checkpoint|get_votes_at|\block|locked|voting_power_at"
)


class GovernanceFlashloan:
    id = "cairo.governance-flashloan"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _VOTE_FN.search(fn.name):
                continue
            if not _SPOT_BALANCE.search(fn.body):
                continue
            if _SNAPSHOT.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' derives voting power from a spot balance_of; a "
                    f"flash loan can inflate it — use a snapshot/checkpoint"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
