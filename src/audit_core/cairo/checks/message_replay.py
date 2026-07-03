"""Detector: L1->L2 message replay / unconsumed messages.

An ``#[l1_handler]`` credits L2 state based on an L1 message. If it mutates
balances or supply without recording that the message (or its nonce) was already
processed, a replayed or duplicated message double-credits. This detector flags
an l1_handler that writes state without any nonce / processed / consumed guard.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "l1l2-message-replay"

_L1_HANDLER = re.compile(
    r"#\[l1_handler\]\s*(?:pub\s+)?fn\s+(?P<name>\w+)\s*\([^)]*\)[^{]*\{"
)
_STATE_WRITE = re.compile(r"\.write\s*\(|\bmint\b|\+=|\bwrite\b")
_GUARD = re.compile(r"(?i)nonce|processed|consumed|replay|already|seen")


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


class MessageReplay:
    id = "cairo.l1l2-message-replay"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _L1_HANDLER.finditer(text):
                brace = text.rfind("{", m.start(), m.end())
                body = text[brace + 1:_body_end(text, brace)]
                if not _STATE_WRITE.search(body):
                    continue
                if _GUARD.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"l1_handler '{m.group('name')}' mutates state without a "
                        f"nonce/processed guard; message may be replayed"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = MessageReplay()
register(DETECTOR)
