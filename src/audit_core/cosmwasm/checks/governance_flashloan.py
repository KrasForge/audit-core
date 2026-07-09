"""Detector: governance / voting-power & flash-loan (#610).

Voting power must be read from a snapshot taken at the proposal's start height
(a ``may_load_at_height`` / snapshot map) or from locked / staked balances, not
from the caller's *spot* balance at vote time — a spot read lets a voter flash-
borrow tokens, vote, and repay in one transaction. This detector flags a vote /
proposal handler that reads a spot balance with no snapshot / height binding.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "governance-flashloan"

_GOV = re.compile(r"(?i)\bvote\b|voting|\bproposal\b|cast_vote|voting_power")
_SPOT = re.compile(r"query_balance|balance_of|BALANCES\.load|\.balance\b|query_all_balances")
_SNAPSHOT = re.compile(
    r"(?i)at_height|snapshot|checkpoint|start_height|locked|staked_at|"
    r"may_load_at_height|load_at_height"
)


class GovernanceFlashloan:
    id = "cosmwasm.governance-flashloan"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not (_GOV.search(name) or _GOV.search(body)):
                    continue
                if not _SPOT.search(body):
                    continue
                if _SNAPSHOT.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.4,
                    message=(
                        f"'{name}' derives voting power from a spot balance with no "
                        f"snapshot / height binding; vulnerable to flash-loan voting"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
