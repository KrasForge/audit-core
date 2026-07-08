"""Detector: reentrancy via a callback / hook (#568).

Complements the ``reentrancy`` detector (which targets generic dispatcher calls).
This one flags a function that invokes a *callback into an external, often
caller-controlled contract* (an ERC token receiver hook, ``on_*`` callback, or
``safe_transfer``) and only *afterwards* updates its accounting state, with no
reentrancy guard. The callee can re-enter before the state is settled.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "reentrancy-callback"

_CALLBACK = re.compile(
    r"\.on_\w+\s*\(|safe_transfer|safe_mint|on_erc|IReceiver|Receiver\b|\.callback\s*\("
)
_STATE_WRITE = re.compile(r"\.write\s*\(")
_GUARD = re.compile(r"(?i)reentran|nonreentrant|_guard\b|ReentrancyGuard")


class ReentrancyCallback:
    id = "cairo.reentrancy-callback"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if _GUARD.search(fn.body):
                continue
            cb = _CALLBACK.search(fn.body)
            if not cb:
                continue
            if _STATE_WRITE.search(fn.body, cb.end()):
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"'{fn.name}' updates state after a callback into an external "
                        f"contract with no reentrancy guard"
                    ),
                    file=fn.file,
                    line=fn.line,
                    function=fn.name,
                ))
        return findings


DETECTOR = ReentrancyCallback()
register(DETECTOR)
