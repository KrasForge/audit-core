"""Detector: cross-contract reentrancy (checks-effects-interactions).

A Soroban contract that moves value (a token ``transfer`` / ``mint`` / ``burn``
or a raw ``invoke_contract``) and *then* writes its own storage leaves itself
open to reentrancy: the invoked contract can call back with stale state. We flag
functions where a storage write follows an external invocation.

Structurally mirrors the rust_wasm reentrancy detector, tuned for soroban_sdk
token-client and storage idioms.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "reentrancy"

# A value-moving token-client call or a raw cross-contract invocation.
_EXTERNAL_CALL = re.compile(
    r"\.transfer(_from)?\(|\.approve\(|\.mint\(|\.burn(_from)?\(|\.clawback\(|"
    r"\binvoke_contract\b|\.try_invoke_contract\(|\.xfer\(",
)
# A storage mutation (persistent / instance / temporary set / update / remove).
_STATE_WRITE = re.compile(
    r"\.set\(\s*&|\.update\(|\.remove\(\s*&|storage\(\)\.\w+\(\)\.set\(",
)


class Reentrancy:
    id = "soroban.reentrancy"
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
                            f"'{fn.name}' writes storage after an external "
                            f"invocation; apply checks-effects-interactions"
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
