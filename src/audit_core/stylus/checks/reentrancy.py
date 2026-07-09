"""Detector: reentrancy (cross-contract call & callback).

An external call made before contract storage is updated leaves the contract
open to reentrancy: the callee can re-enter with stale state. We flag methods
where a storage mutation follows an external call (checks-effects-interactions
violated). Independent of whether the stylus-sdk ``reentrant`` feature is
enabled -- see ``reentrancy_reentrant_flag`` for the feature-gated variant.
"""

from __future__ import annotations

import re

from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "reentrancy"

_EXTERNAL_CALL = re.compile(
    r"\bcall\s*\(|\bdelegate_call\s*\(|\bstatic_call\s*\(|\bRawCall\b|"
    r"\.transfer\(|transfer_eth\(",
)
# A storage write, excluding pure local `let` bindings.
_STATE_WRITE = re.compile(
    r"self\.\w+\.set\(|self\.\w+\.insert\(|self\.\w+\.push\(|self\.\w+\.setter\(",
)


class Reentrancy:
    id = "stylus.reentrancy"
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
