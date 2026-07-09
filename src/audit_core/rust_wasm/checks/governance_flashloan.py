"""Detector: governance / voting-power & flash-loan (#633).

Reading voting power from a spot token balance lets an attacker borrow tokens
via a flash loan, vote, and repay in the same transaction. Robust governance
reads power from a snapshot / checkpoint / lock. We flag vote-shaped functions
that read a spot balance with no snapshot binding.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "governance-flashloan"

_VOTE = re.compile(
    r"\bvote\b|\btally\b|voting_power|cast_vote|\bballot\b|\bproposal\b|"
    r"\bquorum\b|\bdelegate\b",
    re.IGNORECASE,
)
_SPOT_BALANCE = re.compile(r"balance_of\(|\.balance\(\)|token_balance\(")
_SNAPSHOT = re.compile(
    r"balance_of_at|snapshot|checkpoint|get_past_votes|past_balance|"
    r"\block(ed)?\b|voting_escrow|ve_balance|get_prior_votes|at_block",
    re.IGNORECASE,
)


class GovernanceFlashloan:
    id = "rust_wasm.governance-flashloan"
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
                    f"'{fn.name}' derives voting power from a spot balance, not a "
                    f"snapshot/lock (flash-loan governance risk)"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = GovernanceFlashloan()
register(DETECTOR)
