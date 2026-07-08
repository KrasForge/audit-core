"""Detector: input validation of remaining_accounts (#559).

``ctx.remaining_accounts`` is an untyped, caller-controlled slice. Indexing it
directly (``remaining_accounts[0]``) panics out of bounds and, worse, applies no
owner / key / type constraint to whatever account was supplied. Access it with
``.get(i)`` (bounds-checked) and validate each account's key/owner before use.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "input-validation"

# Direct, unchecked indexing into the caller-supplied account slice.
_INDEX = re.compile(r"remaining_accounts\s*\[")


class InputValidation:
    id = "solana.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _INDEX.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message=(
                            "remaining_accounts indexed directly without a bounds "
                            "/ constraint check; use .get(i) and validate key+owner"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
