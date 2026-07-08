"""Detector: native-asset value accounting (#636).

A ``#[ink(payable)]`` message accepts native value, but if it never reads
``self.env().transferred_value()`` it does not account for the funds it just
received — the value is silently absorbed into the contract balance with no
per-caller credit and often no withdraw path (trapped funds). This flags a
payable message that ignores ``transferred_value``.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "native-value-accounting"

_TRANSFERRED = re.compile(r"transferred_value")


class NativeValueAccounting:
    id = "ink.native-value-accounting"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if "payable" not in (m.group("flags") or ""):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if _TRANSFERRED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"payable message '{m.group('name')}' never reads "
                        f"transferred_value(); received native value is unaccounted"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = NativeValueAccounting()
register(DETECTOR)
