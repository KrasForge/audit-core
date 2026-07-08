"""Detector: input validation (#604).

An ``entry`` function is a direct transaction boundary: numeric parameters
(amounts, indices, basis points) reach it straight from the caller. Using such a
parameter with no range/zero check (no ``assert!`` and no ``abort`` in the body)
lets a zero or out-of-range value drive the logic — zero-amount transfers,
division by zero, index overruns.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "input-validation"

_ENTRY = re.compile(
    r"(?:public\s+entry|entry\s+public|public\(\w+\)\s+entry|\bentry)\b"
)
_NUMERIC_PARAM = re.compile(r":\s*(?:u8|u16|u32|u64|u128|u256)\b")
_VALIDATED = re.compile(r"assert!|abort\b|\bassert_")


class InputValidation:
    id = "move.input-validation"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                mods = m.group("mods") or ""
                if not _ENTRY.search(mods):
                    continue
                if not _NUMERIC_PARAM.search(m.group("params")):
                    continue
                if _VALIDATED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"entry '{m.group('name')}' consumes numeric input with no "
                        f"range/zero validation (no assert or abort)"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = InputValidation()
register(DETECTOR)
