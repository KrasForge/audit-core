"""Detector: missing access control on #[ink(message)].

A mutating ``#[ink(message)]`` that performs a privileged action (writing an
owner/admin/config field, replacing the code hash, or terminating the contract)
must check the caller. This detector flags such a message when its body has no
caller/owner authorization check.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "missing-access-control"

_PRIVILEGED = re.compile(
    r"self\.(?:owner|admin|governance|config|paused|whitelist|authority|manager|"
    r"root|operator)\b\s*(?:=|\.(?:insert|set|put|remove)\s*\()"
    r"|set_code_hash|terminate_contract"
)
_AUTH = re.compile(
    r"(?i)\.caller\s*\(\)|ensure!|require\b|assert\b|only_owner|only_admin|_role|ensure_owner"
)


class MissingAccessControl:
    id = "ink.missing-access-control"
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
                if not _PRIVILEGED.search(body):
                    continue
                if _AUTH.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.5,
                    message=(
                        f"privileged message '{m.group('name')}' has no "
                        f"caller/owner authorization check"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = MissingAccessControl()
register(DETECTOR)
