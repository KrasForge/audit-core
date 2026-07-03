"""Detector: account type confusion (cosplay) / missing discriminator check.

Anchor's ``Account<'info, T>`` validates an 8-byte discriminator before it hands
back a typed account, so a different account type cannot be passed in its place.
Manual deserialization paths skip that check: ``T::try_from_slice(&data)``,
``try_deserialize_unchecked``, or SPL ``unpack_unchecked`` read raw bytes as a
type without confirming the account actually is that type. That is the classic
"cosplay" bug, where one account cosplays as another.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "account-type-confusion"

# Manual / unchecked deserialization sites that bypass discriminator validation.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("try_from_slice", re.compile(r"\btry_from_slice\s*\(")),
    ("try_deserialize_unchecked", re.compile(r"\btry_deserialize_unchecked\s*\(")),
    ("unpack_unchecked", re.compile(r"\bunpack_unchecked\s*\(")),
    ("deserialize", re.compile(r"::deserialize\s*\(\s*&mut\b")),
)
_GUARD = re.compile(r"discriminator|ACCOUNT_DISCM|try_deserialize\s*\((?!_unchecked)")


class AccountCosplay:
    id = "solana.account-type-confusion"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                stripped = line.strip()
                if stripped.startswith("//"):
                    continue
                for name, pat in _PATTERNS:
                    if pat.search(line) and not _GUARD.search(line):
                        findings.append(Finding(
                            detector=self.id,
                            category=self.category,
                            severity="high",
                            confidence=0.5,
                            message=(
                                f"manual deserialization via {name} without a "
                                f"discriminator check (account type confusion)"
                            ),
                            file=sf.path,
                            line=i,
                        ))
                        break
        return findings


DETECTOR = AccountCosplay()
register(DETECTOR)
