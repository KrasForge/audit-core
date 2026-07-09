"""Detector: cross-message state-commit ordering ("reentrancy").

TON's actor model processes one message per transaction -- there is no
synchronous callback the way EVM reentrancy works. The TON-native analogue is
ordering: an entrypoint that sends an outbound message (``send_raw_message()``/
``self.send(...)``) *before* committing its own persistent-storage change
(``set_data()``/``self.field = ...``) leaves a window where a subsequent
inbound message (including a bounce of the very message just sent) is
processed against stale committed state. We flag entrypoints where a state
commit follows a send in program order.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "reentrancy"

_SEND_CALL = re.compile(
    r"\bsend_raw_message\s*\(|self\s*\.\s*(?:send|reply|forward)\s*\(|\bsend\s*\("
)
_STATE_WRITE = re.compile(
    r"\bset_data\s*\(|\bsave_data\s*\(|self\s*\.\s*\w+\s*[+\-*/]?=(?!=)"
)


class Reentrancy:
    id = "ton.reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.entry_points(ctx):
            if fn.kind not in ("recv_internal", "receive"):
                continue
            seen_send = False
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith(("//", ";;")):
                    continue
                if seen_send and _STATE_WRITE.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"'{fn.name}' commits state after sending a "
                            f"message; commit storage before sending"
                        ),
                        file=fn.file,
                        line=fn.line + i,
                        context=fn.name,
                    ))
                    break
                if _SEND_CALL.search(line):
                    seen_send = True
        return findings


DETECTOR = Reentrancy()
register(DETECTOR)
