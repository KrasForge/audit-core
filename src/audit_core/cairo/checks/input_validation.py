"""Detector: input validation (#581).

An external function that stores a caller-supplied ``ContractAddress`` without
rejecting the zero address can brick the protocol (funds sent to address 0,
un-revokable roles). This detector flags an external function that takes an
address parameter and writes to storage without any zero-address check
(``is_zero`` / ``!= 0`` / ``assert_not_zero``).
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "input-validation"

_ADDR_PARAM = re.compile(r"(\w+)\s*:\s*ContractAddress")
_STATE_WRITE = re.compile(r"\.write\s*\(")
_ZERO_CHECK = re.compile(
    r"(?i)is_zero|is_non_zero|!=\s*0|assert_not_zero|contract_address_const|!= .*zero"
)


class InputValidation:
    id = "cairo.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            params = [p for p in _ADDR_PARAM.findall(fn.params) if p != "self"]
            if not params:
                continue
            if not _STATE_WRITE.search(fn.body):
                continue
            if _ZERO_CHECK.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' stores address parameter(s) {params} with no "
                    f"zero-address / range validation"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
