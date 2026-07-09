"""Detector: reentrancy (cross-contract call & callback) (#617).

An external call or token transfer made before contract state is updated leaves
the contract open to reentrancy: the callee can re-enter with stale state. We
flag functions where a state mutation follows an external call (checks-effects-
interactions violated).
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "reentrancy"

_EXTERNAL_CALL = re.compile(
    r"\.transfer\(|\.transfer_from\(|\.send\(|\.call\(|\binvoke\(|"
    r"cross_contract|\.try_call\(|\.pay\(|\.withdraw_to\(|\.ext\(|ext_contract",
)
# A state write, excluding pure local `let` bindings.
_STATE_WRITE = re.compile(
    r"self\.\w+\s*=(?!=)|self\.\w+\s*[+\-*/]=|\.save\(|\.insert\(|\.set\(|"
    r"\.remove\(|self\.\w+\.set\(",
)


class Reentrancy:
    id = "rust_wasm.reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            seen_call = False
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                if seen_call and _STATE_WRITE.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"'{fn.name}' updates state after an external call; "
                            f"apply checks-effects-interactions"
                        ),
                        file=fn.file,
                        line=fn.line + i,
                        context=fn.name,
                    ))
                    break
                if _EXTERNAL_CALL.search(line):
                    seen_call = True
        return findings


DETECTOR = Reentrancy()
register(DETECTOR)
