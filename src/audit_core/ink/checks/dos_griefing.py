"""Detector: DoS & griefing via loop over external effects (#620).

A message that loops and performs a fallible external effect per iteration
(``env().transfer``, a cross-contract ``invoke``, or an ``unwrap``) traps the
whole transaction on any single failure, and is unbounded if the loop ranges
over a caller-supplied collection. Complements storage-exhaustion, which watches
iteration/growth of storage collections.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "dos-griefing"

_LOOP = re.compile(r"\bfor\s+\w+\s+in\b|\bwhile\s+")
_RISK = re.compile(r"\.transfer\s*\(|\.invoke\s*\(|\.unwrap\s*\(|\.expect\s*\(|panic!")


class DosGriefing:
    id = "ink.dos-griefing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                loop = _LOOP.search(body)
                if not loop:
                    continue
                if not _RISK.search(body, loop.end()):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"message '{m.group('name')}' performs a fallible effect "
                        f"inside a loop; one failure traps the whole tx (DoS/griefing)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = DosGriefing()
register(DETECTOR)
