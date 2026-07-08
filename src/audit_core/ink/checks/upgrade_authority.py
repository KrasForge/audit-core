"""Detector: upgrade (set_code_hash) authority (#612).

``set_code_hash`` replaces the contract's executing code. A message that calls it
without an owner/admin gate lets anyone hijack the contract. This flags a
``set_code_hash`` call inside a message body that has no caller/owner check.
"""

from __future__ import annotations

import re

from audit_core.ink.checks import _common
from audit_core.ink.detectors import DetectorContext, register
from audit_core.ink.findings import Finding

_CATEGORY = "upgrade-authority"

_UPGRADE = re.compile(r"set_code_hash")
_AUTH = re.compile(
    r"(?i)\.caller\s*\(\)|ensure_owner|only_owner|only_admin|_role|require_auth"
)


class UpgradeAuthority:
    id = "ink.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            text = sf.text
            for m in _common.MESSAGE_FN.finditer(text):
                brace = m.end() - 1
                body = text[brace + 1:_common.body_end(text, brace)]
                if not _UPGRADE.search(body):
                    continue
                if _AUTH.search(body):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.55,
                    message=(
                        f"message '{m.group('name')}' calls set_code_hash with no "
                        f"owner/admin authorization gate"
                    ),
                    file=sf.path,
                    line=text.count("\n", 0, m.start()) + 1,
                    message_name=m.group("name"),
                ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
