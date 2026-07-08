"""Detector: vault / share-accounting (#586).

A share-minting vault must derive shares from a *tracked* total (a stored
``total_assets``) and guard the first deposit (mint against a minimum / burn
seed shares), or the classic first-depositor inflation attack applies. Deriving
shares from the contract's *raw* on-chain balance (``query_balance``) lets an
attacker donate tokens to skew the share price, and a missing zero-supply guard
lets the first depositor set an arbitrary rate. This detector flags a
share computation that reads a raw balance or has no first-deposit guard.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "vault-share-accounting"

_SHARES = re.compile(r"(?i)shares?\b")
_RATIO = re.compile(r"multiply_ratio|checked_div|\bshares\b")
_RAW_BALANCE = re.compile(r"query_balance|query_all_balances|query_all_balance")
_FIRST_GUARD = re.compile(
    r"is_zero|MIN_SHARES|MINIMUM_SHARES|MINIMUM_LIQUIDITY|== Uint128::zero|"
    r"supply\.is_zero"
)


class VaultShareAccounting:
    id = "cosmwasm.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for name, body, line in _common.iter_functions(sf.text):
                if not _SHARES.search(body):
                    continue
                if not _RATIO.search(body):
                    continue
                raw = _RAW_BALANCE.search(body)
                if not raw and _FIRST_GUARD.search(body):
                    continue
                reason = (
                    "shares derived from the contract's raw on-chain balance"
                    if raw else
                    "share mint has no first-deposit / zero-supply guard"
                )
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.4,
                    message=(
                        f"'{name}': {reason}; vulnerable to first-depositor / "
                        f"donation share-inflation"
                    ),
                    file=sf.path,
                    line=line,
                    handler=name,
                ))
        return findings


DETECTOR = VaultShareAccounting()
register(DETECTOR)
