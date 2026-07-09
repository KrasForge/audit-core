"""Detector: unchecked transfer.

``transfer(...)``/``force_transfer_to_contract(...)`` move an asset out of the
contract; the Sway standard library reverts the whole call on an insufficient
contract balance, but that internal revert is no substitute for the contract
validating the transfer *before* attempting it (that the amount is bounded by
the caller's tracked balance, not just the contract's raw holdings). We flag a
transfer call with no ``require()``/``assert()`` anywhere earlier in the same
function body.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "unchecked-transfer"

_TRANSFER_CALL = re.compile(r"\btransfer\s*\(|force_transfer_to_contract\s*\(")
_CHECKED = re.compile(r"\brequire\s*\(|\bassert\s*\(|\bassert_eq\s*\(|\bassert_ne\s*\(")


class UncheckedTransfer:
    id = "sway.unchecked-transfer"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            seen_check = False
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                if _CHECKED.search(line):
                    seen_check = True
                    continue
                if _TRANSFER_CALL.search(line) and not seen_check:
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.4,
                        message=(
                            f"'{fn.name}' calls transfer()/force_transfer_to_"
                            f"contract() with no require()/assert() precondition "
                            f"check earlier in the function"
                        ),
                        file=fn.file,
                        line=fn.line + i,
                        context=fn.name,
                    ))
                    break
        return findings


DETECTOR = UncheckedTransfer()
register(DETECTOR)
