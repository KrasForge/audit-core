"""Detector: interaction-before-effect on native transfer (#615).

A checks-effects-interactions violation specific to native value: a message that
sends funds with ``self.env().transfer`` and only *afterwards* updates the
caller's accounting (zeroing a pending/balance entry). A re-entrant callee sees
the un-updated balance. Complements cross-contract-reentrancy, which watches
``*Ref`` cross-contract calls.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "external-call-ordering"

_TRANSFER = re.compile(r"self\.env\(\)\.transfer\s*\(")
_STATE_WRITE = re.compile(
    r"self\.\w+\s*=|self\.\w+\.(?:insert|set|put|remove)\s*\("
)
_GUARD = re.compile(r"(?i)reentran|non_reentrant|\bguard\b|\block\b")


class ExternalCallOrdering:
    id = "ink.external-call-ordering"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                call = _TRANSFER.search(body)
                if not call or _GUARD.search(body):
                    continue
                if _STATE_WRITE.search(body, call.end()):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.45,
                        message=(
                            f"message '{m.group('name')}' updates balances after a "
                            f"native transfer (interaction before effect)"
                        ),
                        file=sf.path,
                        line=text.count("\n", 0, m.start()) + 1,
                        message_name=m.group("name"),
                    ))
        return findings


DETECTOR = ExternalCallOrdering()
register(DETECTOR)
