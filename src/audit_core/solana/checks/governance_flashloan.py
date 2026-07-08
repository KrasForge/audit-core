"""Detector: governance / voting-power & flash-loan (#563).

Voting power taken from a spot token balance (``token_account.amount``) at vote
time is flash-loanable: an attacker borrows tokens, votes, and repays in the
same transaction. Voting weight must come from a snapshot / locked / staked
position (a checkpoint at proposal creation, or a time-locked escrow) rather
than the current balance.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "governance-flashloan"

_GOV_CONTEXT = re.compile(r"\bvote\b|\bvoting\b|\bproposal\b|\bgovernance\b|\bballot\b",
                          re.IGNORECASE)
# Spot balance read used for weight.
_SPOT_BALANCE = re.compile(r"\.amount\b|token_account\.amount|\bbalance\b")
# A snapshot / lock defuses the flash-loan vector.
_SNAPSHOT = re.compile(
    r"\bsnapshot\b|\blocked\b|\block_amount\b|\bcheckpoint\b|\bstaked?\b"
    r"|\bescrow\b|\bveto?ken\b|\bat_slot\b", re.IGNORECASE
)


class GovernanceFlashloan:
    id = "solana.governance-flashloan"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            if not _GOV_CONTEXT.search(text):
                continue
            if _SNAPSHOT.search(text):
                continue
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _SPOT_BALANCE.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            "voting power derived from a spot balance; use a "
                            "snapshot / locked stake (spot balance is flash-loanable)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                    break
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
