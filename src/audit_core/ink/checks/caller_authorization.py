"""Detector: caller authorization on value-moving messages (#607).

Distinct from missing-access-control (which watches owner/admin config writes),
this flags a mutating ``#[ink(message)]`` that moves funds or mints/burns tokens
(native ``env().transfer``, ``transfer_from``, ``mint``, ``burn``) without any
``self.env().caller()`` ownership/authorization check.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "caller-authorization"

_VALUE_MOVE = re.compile(
    r"\.transfer\s*\(|transfer_from\s*\(|\bmint\s*\(|\bburn\s*\("
)
_AUTH = re.compile(
    r"(?i)\.caller\s*\(\)|ensure_owner|only_owner|only_admin|_role|require_auth"
)


class CallerAuthorization:
    id = "ink.caller-authorization"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                if "&mut self" not in (m.group("params") or ""):
                    continue
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _VALUE_MOVE.search(body):
                    continue
                if _AUTH.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.45,
                    message=(
                        f"message '{m.group('name')}' moves funds/tokens with no "
                        f"caller authorization check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = CallerAuthorization()
register(DETECTOR)
