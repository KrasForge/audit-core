"""Detector: asset / token compatibility (#631).

Hardcoding a token's decimals (a literal ``1e18`` scale or ``pow(18)``) assumes
every PSP22 token uses 18 decimals; many do not, so amounts are mis-scaled. This
flags a hardcoded decimal scale in a message that does not read the token's own
``decimals`` value.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "token-compatibility"

_HARDCODED = re.compile(
    r"1_000_000_000_000_000_000|10u128\.pow\(\s*1[0-9]|10u128\.pow\(\s*18|"
    r"\bpow\(\s*18\s*\)|10\.pow\(\s*18|decimals\s*=\s*1[0-9]\b"
)
_DYNAMIC = re.compile(r"self\.decimals|\.decimals\s*\(\)|token_decimals")


class TokenCompatibility:
    id = "ink.token-compatibility"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                code = "\n".join(_common.strip_literals(ln) for ln in body.splitlines())
                if not _HARDCODED.search(code) or _DYNAMIC.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="low",
                    confidence=0.4,
                    message=(
                        f"message '{m.group('name')}' hardcodes token decimals; "
                        f"non-18-decimal PSP22 tokens will be mis-scaled"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = TokenCompatibility()
register(DETECTOR)
