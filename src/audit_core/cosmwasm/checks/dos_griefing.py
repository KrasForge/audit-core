"""Detector: DoS / griefing via work inside a loop (#580).

Complementary to ``unbounded-iteration`` (unbounded storage ``range``): a loop
over a caller-supplied collection that performs a storage ``load`` or a
cross-contract ``querier`` call on every iteration multiplies gas by the input
length, so a large input griefs the message (or bricks a batch that must
succeed atomically). This detector flags a ``for`` loop whose body issues a
query or storage load.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "dos-griefing"

_FOR = re.compile(r"\bfor\s+\w+\s+in\s+[^{;]*\{")
_WORK = re.compile(r"\.query\w*\s*\(|\.load\s*\(|querier\.")


class DosGriefing:
    id = "cosmwasm.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FOR.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common._brace_end(text, brace)]
                if not _WORK.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        "storage load / cross-contract query inside a for-loop over "
                        "a caller-supplied collection; gas scales with input (DoS/grief)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
