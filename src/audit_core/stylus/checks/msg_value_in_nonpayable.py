"""Detector: msg::value() read in a non-payable method.

The stylus-sdk router reverts any call that attaches nonzero value to a method
not marked ``#[payable]`` before the method body ever runs. A method that reads
``msg::value()`` without being ``#[payable]`` therefore always observes zero: the
value-handling branch is either dead code or, more likely, a missing
``#[payable]`` attribute that silently breaks the intended payment / deposit
flow. We flag such methods.
"""

from __future__ import annotations

import re

from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "msg-value-nonpayable"

_MSG_VALUE = re.compile(r"msg::value\s*\(\s*\)")


class MsgValueInNonpayable:
    id = "stylus.msg-value-nonpayable"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.is_payable:
                continue
            m = _MSG_VALUE.search(fn.body)
            if not m:
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.5,
                message=(
                    f"'{fn.name}' reads msg::value() but is not marked "
                    f"#[payable]; any nonzero-value call reverts before the body "
                    f"runs (missing #[payable] or dead code)"
                ),
                file=fn.file,
                line=fn.line + fn.body.count("\n", 0, m.start()),
                context=fn.name,
            ))
        return findings


DETECTOR = MsgValueInNonpayable()
register(DETECTOR)
