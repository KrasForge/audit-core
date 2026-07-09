"""Detector: native TON value accounting.

A contract that accepts TON (reads ``msg_value``, ``recv_internal``'s second
parameter, or Tact's ``context().value``) but exposes no withdrawal/forward
path traps those funds forever. We flag contracts that receive value with no
corresponding withdraw/send-out anywhere in the program.
"""

from __future__ import annotations

import re

from audit_core.ton import source
from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "native-value-accounting"

_RECEIVES_VALUE = re.compile(
    r"\bmsg_value\b|context\s*\(\s*\)\s*\.\s*value\b", re.IGNORECASE
)
_WITHDRAW_PATH = re.compile(
    r"\bwithdraw\w*\b|send_raw_message\s*\(|self\s*\.\s*(?:send|reply|forward)\s*\(|"
    r"\bpayout\b|refund",
    re.IGNORECASE,
)


class NativeValueAccounting:
    id = "ton.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = source.joined_text(ctx.sources)
        if not _RECEIVES_VALUE.search(text):
            return []
        if _WITHDRAW_PATH.search(text):
            return []
        # Report at the first value-receiving entrypoint, if any.
        for fn in _common.entry_points(ctx):
            if _RECEIVES_VALUE.search(fn.name + "\n" + fn.body):
                return [Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        "contract accepts TON via msg_value but exposes no "
                        "withdrawal path; funds can be trapped"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = NativeValueAccounting()
register(DETECTOR)
