"""Detector: unchecked cross-contract call result.

An ink! cross-contract call returns a ``Result``. Discarding it with
``let _ = ...`` (or otherwise ignoring the error) silently swallows a failed
call, so the contract proceeds as if it succeeded. This detector flags a
cross-contract call whose ``Result`` is bound to ``_``.
"""

from __future__ import annotations

import re

from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "unchecked-call-result"

_CALL_MARKER = re.compile(r"try_invoke|\.invoke\s*\(|build_call")
# `let _ = <expr up to ;>` (statements may span lines).
_DISCARD = re.compile(r"let\s+_\s*=\s*(?P<expr>[^;]*?);", re.DOTALL)
_REF_VAR = re.compile(r"\b(\w+)\s*:\s*\w+Ref\b")


class UncheckedCallResult:
    id = "ink.unchecked-call-result"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            ref_vars = set(_REF_VAR.findall(text))
            for m in _DISCARD.finditer(text):
                expr = m.group("expr")
                is_call = bool(_CALL_MARKER.search(expr))
                if not is_call:
                    is_call = any(
                        re.search(rf"\b{re.escape(v)}\.\w+\s*\(", expr) for v in ref_vars
                    )
                if not is_call:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message="cross-contract call result discarded (let _ = ...); errors are ignored",
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UncheckedCallResult()
register(DETECTOR)
