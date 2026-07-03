"""Detector: l1_handler authorization.

An ``#[l1_handler]`` receives ``from_address`` (the L1 sender) as its first
argument. Any L1 contract can send a message, so the handler must verify
``from_address`` is the expected L1 contract before acting on the payload. This
detector flags an l1_handler that performs a meaningful action without checking
``from_address``.
"""

from __future__ import annotations

import re

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "l1-handler-auth"

_L1_HANDLER = re.compile(
    r"#\[l1_handler\]\s*(?:pub\s+)?fn\s+(?P<name>\w+)\s*\([^)]*\)[^{]*\{"
)
_ACTION = re.compile(r"\.write\s*\(|call_contract|\bmint\b|send_message_to_l1")
_SENDER_CHECK = re.compile(
    r"from_address\s*==|==\s*from_address|assert[^;]*from_address|require[^;]*from_address"
)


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


class L1HandlerAuth:
    id = "cairo.l1-handler-auth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _L1_HANDLER.finditer(text):
                brace = text.rfind("{", m.start(), m.end())
                body = text[brace + 1:_body_end(text, brace)]
                if not _ACTION.search(body):
                    continue
                if _SENDER_CHECK.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"l1_handler '{m.group('name')}' acts on the message "
                        f"without verifying the L1 sender (from_address)"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    function=m.group("name"),
                ))
        return findings


DETECTOR = L1HandlerAuth()
register(DETECTOR)
