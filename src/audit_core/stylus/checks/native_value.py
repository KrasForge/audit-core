"""Detector: native-asset (ETH) value accounting.

A contract that accepts native value (a ``#[payable]`` method reading
``msg::value()``) but exposes no withdrawal path traps those funds forever. We
flag contracts that receive native value with no corresponding withdraw/transfer
-out.
"""

from __future__ import annotations

import re

from audit_core.stylus import source
from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "native-value-accounting"

_RECEIVES_VALUE = re.compile(r"#\[payable\]|msg::value\(\)|msg_value", re.IGNORECASE)
_WITHDRAW_PATH = re.compile(
    r"\bwithdraw\w*\b|transfer_eth|\.transfer\(|\.send\(|\bpayout\b|\.pay\(|refund",
    re.IGNORECASE,
)


class NativeValue:
    id = "stylus.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = source.joined_text(ctx.sources)
        if not _RECEIVES_VALUE.search(text):
            return []
        if _WITHDRAW_PATH.search(text):
            return []
        # Report at the first value-receiving function.
        for fn in _common.functions(ctx):
            if fn.is_payable or _RECEIVES_VALUE.search(fn.name + "\n" + fn.body):
                return [Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        "contract accepts native value but exposes no withdrawal "
                        "path; funds can be trapped"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = NativeValue()
register(DETECTOR)
