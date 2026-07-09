"""Detector: governance / voting-power & flash-loan.

Reading voting power from a spot Jetton balance lets an attacker borrow
tokens via a flash loan, vote, and repay in the same transaction. Robust
governance reads power from a snapshot / checkpoint / lock. We flag
vote-shaped functions that read a spot balance with no snapshot binding.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "governance-flashloan"

_VOTE = re.compile(
    r"\bvote\b|\btally\b|voting_power|cast_vote|\bballot\b|\bproposal\b|"
    r"\bquorum\b|\bdelegate\b",
    re.IGNORECASE,
)
_SPOT_BALANCE = re.compile(r"get_wallet_data\s*\(\)|jetton_balance|\.balance\b")
_SNAPSHOT = re.compile(
    r"snapshot|checkpoint|_at\s*\(|voting_power_at|locked_until|ve_balance|"
    r"\block(ed)?\b",
    re.IGNORECASE,
)


class GovernanceFlashloan:
    id = "ton.governance-flashloan"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.name + "\n" + fn.body
            if not _VOTE.search(hay):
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
                    f"'{fn.name}' derives voting power from a spot balance, "
                    f"not a snapshot/lock (flash-loan governance risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
