"""Detector: reentrancy via call_contract.

Starknet contracts can be re-entered through a cross-contract call. Writing state
*after* an external ``call_contract`` / dispatcher call (violating
checks-effects-interactions) lets a callee re-enter and observe or exploit the
stale state. This detector flags a state write that follows an external call in
the same function, unless a reentrancy guard is present.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "reentrancy"

_FN = re.compile(r"(?:pub\s+)?fn\s+(?P<name>\w+)\s*\([^)]*\)[^{]*\{")
_EXTERNAL_CALL = re.compile(
    r"call_contract_syscall|Dispatcher\s*\{|\.transfer\s*\(|\.call\s*\(|Dispatcher\b"
)
_STATE_WRITE = re.compile(r"\.write\s*\(")
_GUARD = re.compile(r"(?i)reentran|nonreentrant|_guard\b|ReentrancyGuard")


def _body_end(text: str, brace_pos: int) -> int:
    depth = 0
    for i in range(brace_pos, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return len(text)


class Reentrancy:
    id = "cairo.reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            guarded_file = bool(_GUARD.search(text))
            for m in _FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                call = _EXTERNAL_CALL.search(body)
                if not call:
                    continue
                if _GUARD.search(body) or guarded_file:
                    continue
                write = _STATE_WRITE.search(body, call.end())
                if write:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"'{m.group('name')}' writes state after an external "
                            f"call_contract with no reentrancy guard"
                        ),
                        file=sf.path,
                        line=text.count("\n", 0, m.start()) + 1,
                        function=m.group("name"),
                    ))
        return findings


DETECTOR = Reentrancy()
register(DETECTOR)
