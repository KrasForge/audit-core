"""Detector: arithmetic precision / narrowing casts (#603).

Beyond raw wrapping arithmetic (covered by integer-overflow), a narrowing cast
(``as u8``/``u16``/``u32``/``u64``) on a value-carrying expression silently
truncates when the value exceeds the target width. This flags such a cast in a
message body when no checked conversion (``try_from``/``try_into``) is used.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "arithmetic-precision"

_NARROWING_CAST = re.compile(r"\bas\s+u(?:8|16|32|64)\b")
_CHECKED_CONV = re.compile(r"try_from|try_into")


class ArithmeticPrecision:
    id = "ink.arithmetic-precision"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                code = "\n".join(_common.strip_literals(ln) for ln in body.splitlines())
                cast = _NARROWING_CAST.search(code)
                if not cast or _CHECKED_CONV.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"message '{m.group('name')}' narrows an integer with a "
                        f"'{cast.group().strip()}' cast; value may truncate — use try_from"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = ArithmeticPrecision()
register(DETECTOR)
