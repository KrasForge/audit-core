"""Detector: unvalidated remaining_accounts.

``ctx.remaining_accounts`` are supplied outside the ``#[derive(Accounts)]``
struct, so Anchor performs *no* owner / key / constraint checks on them. An
instruction that iterates ``remaining_accounts`` and feeds them into a CPI or a
token transfer without validating each account's owner or key lets an attacker
inject arbitrary accounts (fake token accounts, attacker-owned programs) into the
value-moving path. We flag such iteration when no validation is present.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "unvalidated-remaining-accounts"

_ITER = re.compile(
    r"remaining_accounts\s*\.\s*iter\(\)|"
    r"for\s+\w+\s+in\s+[^;{]*remaining_accounts|"
    r"remaining_accounts\s*\[",
)
_CPI = re.compile(
    r"\binvoke(_signed)?\s*\(|\btransfer\s*\(|token::transfer|CpiContext",
)
_VALIDATION = re.compile(
    r"require_keys_eq!|\.owner\s*==|==\s*[\w.]*\.owner|\.key\(\)\s*==|"
    r"require!\s*\(|assert_eq!\s*\([^)]*\.key",
)


class UnvalidatedRemainingAccounts:
    id = "solana.unvalidated-remaining-accounts"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            if not (_ITER.search(text) and _CPI.search(text)):
                continue
            if _VALIDATION.search(text):
                continue
            m = _ITER.search(text)
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    "remaining_accounts iterated into a CPI/transfer with no "
                    "owner/key validation; Anchor does not constrain them"
                ),
                file=sf.path,
                line=text.count("\n", 0, m.start()) + 1,
            ))
        return findings


DETECTOR = UnvalidatedRemainingAccounts()
register(DETECTOR)
