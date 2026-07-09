"""Detector: input validation (#634).

A message that stores an ``AccountId`` parameter into storage without rejecting
the zero address can brick a role (owner/recipient set to a burn address) or
misroute funds. This flags a message that assigns an ``AccountId`` parameter to
a storage field with no zero-address check.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "input-validation"

_PARAM = re.compile(r"(\w+)\s*:\s*AccountId\b")
_ZERO_CHECK = re.compile(
    r"AccountId::from|is_zero|!=\s*Account|ZERO_ADDRESS|zero_address|!=\s*self\.zero"
)


class InputValidation:
    id = "ink.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                params = m.group("params") or ""
                names = _PARAM.findall(params)
                if not names:
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if _ZERO_CHECK.search(body):
                    continue
                stored = any(
                    re.search(rf"self\.\w+\s*=\s*{re.escape(n)}\b", body)
                    or re.search(rf"\.insert\s*\([^;]*\b{re.escape(n)}\b", body)
                    for n in names
                )
                if not stored:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"message '{m.group('name')}' stores an AccountId parameter "
                        f"without a zero-address validation check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
