"""Detector: unchecked message sender (TON-specific).

A raw FunC ``recv_internal`` gets no ambient caller identity the way an EVM
contract gets ``msg.sender``: the sender address must be parsed by hand out of
``in_msg_full`` (``in_msg_full.begin_parse()`` then ``load_msg_addr()``) and
compared with ``equal_slices(...)`` against an expected/stored address. A
state change or outbound send with no such verification anywhere in the
function accepts the message from *any* sender. This is distinct from
``ton.access-control`` (which looks for an owner/admin-*style* guard
vocabulary): this flags the narrower, TON-specific case where the low-level
sender-extraction/comparison idiom is entirely absent, regardless of whether
any other guard vocabulary is present.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "unchecked-sender"

_SENDER_CHECK = re.compile(_common.EQUAL_SLICES + r"|sender_address\s*(?:==|!=)")


class UncheckedSender:
    id = "ton.unchecked-sender"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.kind != "recv_internal":
                continue
            if not (_common.mutates_state(fn.body) or _common.sends_message(fn.body)):
                continue
            if _SENDER_CHECK.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"'{fn.name}' changes state / sends a message with no "
                    f"sender_address/equal_slices check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UncheckedSender()
register(DETECTOR)
