"""Detector: asset / token compatibility (#579).

Starknet ERC20s are not uniform: decimals vary and both camelCase
(``transferFrom``) and snake_case (``transfer_from``) entry points exist. Scaling
an amount by a *hardcoded* 18-decimal factor instead of reading the token's own
``decimals()`` breaks for any non-18-decimal token. This detector flags a
hardcoded decimal scale used without a dynamic ``decimals()`` read.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "token-compatibility"

_HARDCODED = re.compile(
    r"1000000000000000000|pow\s*\(\s*10\s*,\s*18\b|10\s*\*\*\s*18|decimals\s*:\s*18\b"
)
_DYNAMIC_DECIMALS = re.compile(r"\.decimals\s*\(\s*\)")


class TokenCompatibility:
    id = "cairo.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            code = "\n".join(_common.strip_literals(ln) for ln in fn.body.splitlines())
            if not _HARDCODED.search(code):
                continue
            if _DYNAMIC_DECIMALS.search(code):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    f"'{fn.name}' hardcodes an 18-decimal scale instead of reading the "
                    f"token's decimals(); breaks for non-18-decimal tokens"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
