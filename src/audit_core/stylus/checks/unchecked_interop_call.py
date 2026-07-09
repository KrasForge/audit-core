"""Detector: unchecked raw interop call.

A raw ``call(...)``/``delegate_call(...)``/``static_call(...)``/``RawCall`` to
another (often Solidity) contract returns a ``Result``. Discarding it with
``let _ = ...`` silently swallows a failed call, so the contract proceeds as if
it succeeded. We flag a discarded binding whose right-hand side makes such a
call.
"""

from __future__ import annotations

import re

from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "unchecked-interop-call"

# A raw interop call into another (often Solidity) contract.
_CALL_MARKER = re.compile(
    r"\bcall\s*\(|\bdelegate_call\s*\(|\bstatic_call\s*\(|\bRawCall\b"
)
# `let _ = <expr up to ;>` — the statement may span lines.
_DISCARD = re.compile(r"let\s+_\s*=\s*(?P<expr>[^;]*?);", re.DOTALL)


class UncheckedInteropCall:
    id = "stylus.unchecked-interop-call"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _DISCARD.finditer(text):
                if not _CALL_MARKER.search(m.group("expr")):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message=(
                        "raw interop-call result discarded (let _ = ...); a "
                        "failed call is silently ignored"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UncheckedInteropCall()
register(DETECTOR)
