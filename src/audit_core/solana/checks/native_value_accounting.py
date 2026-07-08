"""Detector: native-asset (lamport) value accounting (#561).

Relying on an account's raw ``.lamports()`` as the source of truth for an
invariant is unsafe: anyone can force-fund an account (transfer SOL to a PDA)
to inflate its lamport balance, breaking any check of the form
``vault.lamports() >= amount``. Value should be tracked in an internal balance
field the program controls, not read back from the account's lamports.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "native-value-accounting"

# A raw lamport balance used in a comparison / invariant, or a manual credit.
_LAMPORT_INVARIANT = re.compile(r"\.lamports\(\)\s*(?:==|>=|<=|!=|>|<)")
_LAMPORT_CREDIT = re.compile(r"try_borrow_mut_lamports\(\)\??\s*\+=")


class NativeValueAccounting:
    id = "solana.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _LAMPORT_INVARIANT.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.45,
                        message=(
                            "raw account lamports used as an invariant; a "
                            "force-funded balance breaks it (track balance internally)"
                        ),
                        file=sf.path,
                        line=i,
                    ))
                elif _LAMPORT_CREDIT.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "manual lamport credit without balance reconciliation"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = NativeValueAccounting()
register(DETECTOR)
