"""Detector: missing rent-exemption / close-then-reinit revival.

Two account-lifecycle mistakes:

* **Unsafe reinit.** ``init_if_needed`` re-runs initialization on an existing
  account; without a guard that the account is fresh, an attacker can reset a
  live account's state.
* **Manual close revival.** Draining an account's lamports by hand
  (``**acc.try_borrow_mut_lamports()? = 0``) without also zeroing its data and
  discriminator leaves the account revivable within the same transaction. Anchor
  ``#[account(close = ...)]`` does this safely.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "rent-and-revival"

_INIT_IF_NEEDED = re.compile(r"\binit_if_needed\b")
_LAMPORT_MUT = re.compile(r"try_borrow_mut_lamports|lamports\(\)\s*\.\s*borrow_mut")
_ZERO_ASSIGN = re.compile(r"=\s*0\b")
_DATA_ZEROED = re.compile(r"\bfill\(0\)|\.data\.borrow_mut|realloc\(|\bassign\(")


class RentRevival:
    id = "solana.rent-and-revival"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            data_zeroed = bool(_DATA_ZEROED.search(text))
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _INIT_IF_NEEDED.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message="init_if_needed without a reinitialization guard",
                        file=sf.path,
                        line=i,
                    ))
                if _LAMPORT_MUT.search(line) and _ZERO_ASSIGN.search(line) and not data_zeroed:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            "manual lamport drain without zeroing account data; "
                            "closed account may be revived"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = RentRevival()
register(DETECTOR)
