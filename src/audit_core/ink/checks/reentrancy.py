"""Detector: cross-contract reentrancy.

An ink! message that calls another contract and then writes its own storage
(violating checks-effects-interactions) can be re-entered by the callee, which
observes or exploits the stale state. This detector flags a storage write that
follows a cross-contract call in the same message, unless a reentrancy guard is
present.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "cross-contract-reentrancy"

_EXTERNAL_CALL = re.compile(
    r"\.invoke\s*\(|\.try_invoke\s*\(|build_call|\.call\s*\(|\.transfer\s*\("
)
# A contract reference variable: `let x: FooRef` / `x: FooRef =`.
_REF_VAR = re.compile(r"\b(\w+)\s*:\s*\w+Ref\b")
_STATE_WRITE = re.compile(r"self\.\w+\s*=|self\.\w+\.(?:insert|set|put|push|remove)\s*\(")
_GUARD = re.compile(r"(?i)reentran|non_reentrant|\bguard\b|\block\b")


def _first_external_call(body: str) -> int | None:
    """Return the earliest cross-contract call position in *body*, or None.

    Covers explicit call builders and any method call on a ``*Ref`` variable.
    """
    positions = [m.start() for m in _EXTERNAL_CALL.finditer(body)]
    for ref_var in set(_REF_VAR.findall(body)):
        call = re.search(rf"\b{re.escape(ref_var)}\.\w+\s*\(", body)
        if call:
            positions.append(call.start())
    return min(positions) if positions else None


class CrossContractReentrancy:
    id = "ink.cross-contract-reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                call_pos = _first_external_call(body)
                if call_pos is None or _GUARD.search(body):
                    continue
                if _STATE_WRITE.search(body, call_pos):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"message '{m.group('name')}' writes storage after a "
                            f"cross-contract call with no reentrancy guard"
                        ),
                        file=sf.path,
                        line=text.count("\n", 0, m.start()) + 1,
                        message_name=m.group("name"),
                    ))
        return findings


DETECTOR = CrossContractReentrancy()
register(DETECTOR)
