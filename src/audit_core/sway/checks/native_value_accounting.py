"""Detector: native-asset (forwarded coin) value accounting.

A contract that accepts forwarded coins (a ``#[payable]`` method reading
``msg_amount()``) but exposes no withdrawal path traps those funds forever. We
flag contracts that receive forwarded value with no corresponding
withdraw/transfer-out.
"""

from __future__ import annotations

import re

from audit_core.sway import source
from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "native-value-accounting"

_RECEIVES_VALUE = re.compile(r"#\[payable\]|msg_amount\s*\(\s*\)", re.IGNORECASE)
_WITHDRAW_PATH = re.compile(
    r"\bwithdraw\w*\b|\btransfer\s*\(|force_transfer_to_contract\s*\(|"
    r"\bpayout\b|refund",
    re.IGNORECASE,
)


class NativeValueAccounting:
    id = "sway.native-value-accounting"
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
                        "contract accepts forwarded coins via msg_amount() but "
                        "exposes no withdrawal path; funds can be trapped"
                    ),
                    file=fn.file,
                    line=fn.line,
                    context=fn.name,
                )]
        return []


DETECTOR = NativeValueAccounting()
register(DETECTOR)
