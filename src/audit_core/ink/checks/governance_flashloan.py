"""Detector: governance / voting-power & flash-loan (#638).

A voting/proposal message that reads voting weight from a *spot* balance
(``self.balances.get`` / ``balance_of``) lets an attacker flash-borrow tokens,
vote, and repay in one transaction. Weight must come from a snapshot/checkpoint
or a lock. This flags spot-balance voting weight with no snapshot/lock marker.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "governance-flashloan"

_GOV_FN = re.compile(r"(?i)vote|cast|propose|delegate|quorum")
_SPOT = re.compile(r"balances\.get\s*\(|balance_of\s*\(")
_SNAPSHOT = re.compile(
    r"(?i)snapshot|checkpoint|locked|lock_end|voting_power_at|past_votes|get_votes_at"
)


class GovernanceFlashloan:
    id = "ink.governance-flashloan"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if not _GOV_FN.search(m.group("name")):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _SPOT.search(body) or _SNAPSHOT.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"governance message '{m.group('name')}' derives voting power "
                        f"from spot balance; flash-loan votable — use a snapshot/lock"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
