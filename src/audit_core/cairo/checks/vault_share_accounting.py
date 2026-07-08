"""Detector: vault / share-accounting (#574).

An ERC4626-style vault that derives share price from the contract's *raw* token
balance (``balance_of(get_contract_address())``) is manipulable by a direct
token donation, and combined with an empty vault enables the classic
first-depositor / inflation attack. Internal accounting (a stored
``total_assets``) plus a minimum-liquidity / dead-shares offset is the fix. This
detector flags shares derived from a raw contract balance.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "vault-share-accounting"

_RAW_BALANCE = re.compile(
    r"balance_of\s*\(\s*get_contract_address\s*\(\s*\)\s*\)"
    r"|balanceOf\s*\(\s*get_contract_address"
)
_SHARE_CTX = re.compile(r"(?i)\bshares?\b|deposit|mint|total_supply|total_shares")


class VaultShareAccounting:
    id = "cairo.vault-share-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _RAW_BALANCE.search(fn.body):
                continue
            if not (_SHARE_CTX.search(fn.body) or _SHARE_CTX.search(fn.name)):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' derives shares from the vault's raw token balance; "
                    f"donation-manipulable / first-depositor inflation"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = VaultShareAccounting()
register(DETECTOR)
