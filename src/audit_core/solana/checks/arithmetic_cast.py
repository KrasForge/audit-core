"""Detector: narrowing casts / precision loss (#550).

Beyond the ``unchecked-math`` add/sub focus, ``as`` casts silently truncate:
``amount as u32`` drops the high bits of a ``u64``, ``as u64`` on an ``i64`` or
``f64`` loses sign / fraction. Amount and balance math should use
``u32::try_from`` / ``TryInto`` (which error on overflow) rather than a lossy
``as`` cast.
"""

from __future__ import annotations

import re

from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "arithmetic-cast"

# A primitive-narrowing / precision-losing `as` cast.
_CAST = re.compile(r"\bas\s+(?:u|i)(?:8|16|32|64|128)\b|\bas\s+f(?:32|64)\b")


class ArithmeticCast:
    id = "solana.arithmetic-cast"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _CAST.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            "lossy 'as' numeric cast may truncate/lose precision; "
                            "use try_from / try_into with a checked error path"
                        ),
                        file=sf.path,
                        line=i,
                    ))
        return findings


DETECTOR = ArithmeticCast()
register(DETECTOR)
