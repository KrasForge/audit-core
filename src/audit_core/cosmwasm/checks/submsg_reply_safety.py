"""Detector: sub-message reply id safety (#577).

Complementary to ``reply-reentrancy``: when a contract dispatches a ``SubMsg``
with a reply id it must have a ``reply`` entry point that dispatches on
``msg.id`` and rejects unknown ids. A reply id that is dispatched but never
handled (no ``reply`` entry point), or a ``reply`` that does not match on
``msg.id``, silently drops the callee result — the contract assumes success it
never verified. This detector flags both cases.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding
from audit_core.cosmwasm.source import entry_points

_CATEGORY = "submsg-reply-safety"

_REPLY_SUBMSG = re.compile(r"SubMsg::reply_on_\w+|SubMsg::reply_always")
_ID_MATCH = re.compile(r"msg\.id|reply\.id|\.id\b")


class SubmsgReplySafety:
    id = "cosmwasm.submsg-reply-safety"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        uses_reply_id = any(_REPLY_SUBMSG.search(sf.text) for sf in ctx.sources)
        if not uses_reply_id:
            return []
        eps = entry_points(ctx.sources)
        if "reply" not in eps:
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    "SubMsg dispatched with a reply id but no reply entry point; "
                    "the callee result is never handled"
                ),
                handler="reply",
            ))
            return findings

        for sf in ctx.sources:
            found = _common.fn_body(sf.text, "reply")
            if found is None:
                continue
            body, line = found
            if not _ID_MATCH.search(body):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        "reply() does not dispatch on msg.id; replies from "
                        "different sub-messages are conflated / unmatched"
                    ),
                    file=sf.path,
                    line=line,
                    handler="reply",
                ))
        return findings


DETECTOR = SubmsgReplySafety()
register(DETECTOR)
