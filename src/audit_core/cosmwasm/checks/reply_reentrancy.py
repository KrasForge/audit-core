"""Detector: reply / sub-message reentrancy.

A sub-message dispatched with a ``reply`` suspends the caller and resumes in
``reply`` after the callee runs, so a state write that happens *after* the
sub-message is dispatched (but is expected to be seen by the reply) races with
whatever the callee does, including re-entering this contract. This detector
flags a state write that follows a reply-bearing sub-message dispatch in the same
function. The safe pattern saves any needed context before dispatching.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "reply-reentrancy"

_FN = re.compile(r"pub\s+fn\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\([^)]*\)[^{]*\{")
_SUBMSG = re.compile(r"SubMsg::reply_on_\w+|SubMsg::reply_always|\.add_submessage\s*\(")
_STATE_WRITE = re.compile(r"\.save\s*\(|\.update\s*\(|\.remove\s*\(")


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


class ReplyReentrancy:
    id = "cosmwasm.reply-reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_body_end(text, brace)]
                dispatch = _SUBMSG.search(body)
                if not dispatch:
                    continue
                if _STATE_WRITE.search(body, dispatch.end()):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            f"'{m.group('name')}' writes state after dispatching a "
                            f"reply-bearing sub-message; state can race with the reply"
                        ),
                        file=sf.path,
                        line=text.count("\n", 0, m.start()) + 1,
                        handler=m.group("name"),
                    ))
        return findings


DETECTOR = ReplyReentrancy()
register(DETECTOR)
