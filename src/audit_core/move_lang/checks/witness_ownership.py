"""Detector: object ownership / one-time-witness escape (Sui) (#618).

Sui guarantees a one-time witness only for the module ``init`` function. Any
*other* public function that accepts an all-caps witness type and treats it as a
one-time witness — without ``sui::types::is_one_time_witness(&w)`` — can be
called with a forged instance, defeating the "exactly once" guarantee behind
publisher/registry setup. Companion to ``sui-object-ownership``.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "witness-ownership"

# public fun taking an ALL_CAPS witness-typed parameter (OTW naming convention).
_OTW_FN = re.compile(
    r"public\s+(?:entry\s+)?fun\s+(?P<name>\w+)\s*(?:<[^>]*>)?\s*\("
    r"(?P<params>[^)]*\b\w+\s*:\s*[A-Z][A-Z0-9_]{1,}\b[^)]*)\)(?P<header>[^{;]*)\{"
)
_CHECKED = re.compile(r"is_one_time_witness")


class WitnessOwnership:
    id = "move.witness-ownership"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        if ctx.chain not in ("sui", "generic"):
            return []
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                fn = _OTW_FN.match(sf.text, m.start())
                if fn is None:
                    continue
                if m.group("name") == "init":
                    continue
                if _CHECKED.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"public '{m.group('name')}' accepts a one-time-witness type "
                        f"without is_one_time_witness(); a forged witness is accepted"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = WitnessOwnership()
register(DETECTOR)
