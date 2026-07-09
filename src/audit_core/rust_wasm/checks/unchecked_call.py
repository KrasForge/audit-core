"""Detector: unchecked external-call result.

A fallible external / cross-contract call (a token ``transfer``, a raw
``invoke``/``call``, a ``send``) returns a ``Result``. Discarding it with
``let _ = ...`` silently swallows a failed call, so the contract proceeds as if
it succeeded. We flag a discarded binding whose right-hand side makes such a
call.

Framework-agnostic: matches the value-moving / cross-contract call shapes shared
across the Rust/Wasm ecosystems (ink!, near, cosmwasm, soroban, raw wasm), so it
fits the pack's generic remit.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "unchecked-call-result"

# A fallible external / value-moving call.
_CALL_MARKER = re.compile(
    r"\.transfer(_from)?\(|\.send\(|\.call\(|\.invoke\(|invoke_contract|"
    r"try_invoke|build_call|\.pay\(|cross_contract|\.try_\w+\(",
)
# `let _ = <expr up to ;>` — the statement may span lines.
_DISCARD = re.compile(r"let\s+_\s*=\s*(?P<expr>[^;]*?);", re.DOTALL)


class UncheckedCallResult:
    id = "rust_wasm.unchecked-call-result"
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
                        "external-call result discarded (let _ = ...); a failed "
                        "call is silently ignored"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                ))
        return findings


DETECTOR = UncheckedCallResult()
register(DETECTOR)
