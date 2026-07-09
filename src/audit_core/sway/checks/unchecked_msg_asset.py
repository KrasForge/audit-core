"""Detector: unchecked forwarded asset id.

A function that reads ``msg_amount()`` (the amount of coins forwarded with the
call) without also checking ``msg_asset_id()`` accepts payment in *any* asset
the caller chooses to forward, not just the one the contract's accounting
assumes -- a caller can pay in a worthless asset and the contract will credit
it as if it were the expected one. We flag functions that read msg_amount()
with no reference to msg_asset_id() in the same body.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "unchecked-msg-asset"

_MSG_AMOUNT = re.compile(r"\bmsg_amount\s*\(\s*\)")
_MSG_ASSET = re.compile(r"\bmsg_asset_id\s*\(\s*\)")


class UncheckedMsgAsset:
    id = "sway.unchecked-msg-asset"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            m = _MSG_AMOUNT.search(fn.body)
            if not m:
                continue
            if _MSG_ASSET.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"'{fn.name}' reads msg_amount() without checking "
                    f"msg_asset_id(); it accepts payment in any asset"
                ),
                file=fn.file,
                line=fn.line + fn.body.count("\n", 0, m.start()),
                context=fn.name,
            ))
        return findings


DETECTOR = UncheckedMsgAsset()
register(DETECTOR)
