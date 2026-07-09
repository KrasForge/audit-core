"""Detector: native-asset value accounting (#629).

A contract that accepts native value (payable / attached deposit) but exposes no
withdrawal path traps those funds forever. We flag contracts that receive native
value with no corresponding withdraw/transfer-out.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm import source
from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "native-value-accounting"

_RECEIVES_VALUE = re.compile(
    r"#\[payable\]|attached_deposit|transferred_value|msg\.value|env\(\)\.value|"
    r"received_funds|funds_received|\bpayable\b|deposit_value",
    re.IGNORECASE,
)
_WITHDRAW_PATH = re.compile(
    r"\bwithdraw\w*\b|\.transfer\(|\.send\(|\bpayout\b|\.pay\(|env\(\)\.transfer|"
    r"transfer_to|refund",
    re.IGNORECASE,
)


class NativeValue:
    id = "rust_wasm.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        text = source.joined_text(ctx.sources)
        if not _RECEIVES_VALUE.search(text):
            return []
        if _WITHDRAW_PATH.search(text):
            return []
        # Report at the first value-receiving function.
        for fn in _common.functions(ctx):
            if _RECEIVES_VALUE.search(fn.name + "\n" + fn.body + "\n" + fn.params):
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
