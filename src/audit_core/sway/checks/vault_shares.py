"""Detector: vault / share-accounting.

Deriving share amounts from a raw asset balance (``balance_of``/``this_balance``)
rather than a tracked ``total_assets`` exposes a vault to the classic
first-depositor / inflation attack: an attacker donates the asset to skew the
balance and steals later deposits. We flag share math that reads a raw balance
with no first-deposit guard.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "vault-share-accounting"

_SHARES = re.compile(r"\bshares?\b", re.IGNORECASE)
_RAW_BALANCE = re.compile(r"balance_of\(|\.balance\(\)|token_balance\(|this_balance\(")
_FIRST_DEPOSIT_GUARD = re.compile(
    r"==\s*0|is_zero|is_empty|MINIMUM_LIQUIDITY|min_shares|total_supply\(\)\s*==",
    re.IGNORECASE,
)


class VaultShares:
    id = "sway.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _SHARES.search(fn.body):
                continue
            if not _RAW_BALANCE.search(fn.body):
                continue
            if _FIRST_DEPOSIT_GUARD.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' derives shares from a raw balance with no "
                    f"first-depositor/inflation guard"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = VaultShares()
register(DETECTOR)
