"""Detector: reentrancy (cross-contract abi() call & callback).

An external ``abi(Trait, id)`` call (or an asset ``transfer``) made before
contract storage is updated leaves the contract open to reentrancy: the callee
can re-enter with stale state. We flag methods where a storage mutation follows
an external call (checks-effects-interactions violated).
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "reentrancy"

_EXTERNAL_CALL = re.compile(
    r"\babi\s*\(\s*\w+\s*,|\btransfer\s*\(|force_transfer_to_contract\s*\("
)
# A storage write, excluding pure local `let` bindings.
_STATE_WRITE = re.compile(
    r"storage\s*\.\s*\w+(?:\s*\.\s*\w+)*\s*\.\s*(?:write|insert|push)\s*\("
)


class Reentrancy:
    id = "sway.reentrancy"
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
                            f"'{fn.name}' updates storage after an external call; "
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
