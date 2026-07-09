"""Detector: rounding / precision direction (#596).

Share/asset conversions must round in the protocol's favour. A conversion
function (``redeem`` / ``withdraw`` / ``convert`` / ``preview_*``) that uses a
bare integer division picks the language default (truncation) with no explicit
intent, which frequently rounds in the *user's* favour and leaks value. Using an
explicit ``mul_div_floor`` / ``mul_div_ceil`` (or a documented ceil/floor) states
the direction and clears the flag.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "rounding-direction"

_CONV_NAME = re.compile(
    r"redeem|withdraw|deposit|convert|preview|shares?_to|assets?_to|to_shares|to_assets"
)
_BARE_DIV = re.compile(r"[\w)\]]\s*/\s*[\w(]")
_ROUNDED = re.compile(
    r"ceil|floor|round_up|round_down|mul_div|div_ceil|div_floor|rounding"
)


class RoundingDirection:
    id = "move.rounding-direction"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                if not _CONV_NAME.search(m.group("name")):
                    continue
                code = "\n".join(_common.strip_literals(ln) for ln in body.splitlines())
                if _ROUNDED.search(code):
                    continue
                if not _BARE_DIV.search(code):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"conversion '{m.group('name')}' uses bare integer division "
                        f"with no explicit rounding direction; confirm it does not "
                        f"round in the user's favour"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = RoundingDirection()
register(DETECTOR)
