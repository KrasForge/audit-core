"""Detector: reentrancy / effect-ordering (#591).

Move's linear types block classic storage reentrancy, but a checks-effects
violation still bites: if a function borrows global state mutably, makes an
external module call (a token transfer, a dispatchable callback), and only then
updates the borrowed state, a re-entrant call observes stale balances. The safe
order is to write the effect *before* the external interaction.
"""

from __future__ import annotations

import re

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "reentrancy"

_BORROW_MUT = re.compile(r"\bborrow_global_mut\s*<")
_CALL = re.compile(r"\b(?P<mod>\w+)::(?P<fn>\w+)\s*\(")
_ASSIGN = re.compile(r"\b\w+\.\w+\s*=\s*[^=]")
# Module prefixes that are not "external interactions" for ordering purposes.
_SAFE_MODS = {
    "signer", "error", "vector", "option", "std", "type_info", "event",
    "table", "smart_table", "math", "math64", "math128", "timestamp",
    "string", "bcs", "hash", "object",
}


class Reentrancy:
    id = "move.reentrancy"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for m, body in _common.iter_functions(sf.text):
                if not _BORROW_MUT.search(body):
                    continue
                call_pos = None
                for cm in _CALL.finditer(body):
                    if cm.group("mod") in _SAFE_MODS:
                        continue
                    if cm.group("fn").startswith("borrow_global"):
                        continue
                    call_pos = cm.start()
                    break
                if call_pos is None:
                    continue
                assign = _ASSIGN.search(body)
                if assign is None or assign.start() < call_pos:
                    continue  # effect written before the interaction (safe)
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"function '{m.group('name')}' updates borrowed state after an "
                        f"external call (effects-after-interaction); reorder or guard it"
                    ),
                    file=sf.path,
                    line=_common.line_of(sf.text, m.start()),
                    function=m.group("name"),
                ))
        return findings


DETECTOR = Reentrancy()
register(DETECTOR)
