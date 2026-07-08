"""Detector: upgrade (replace_class) authority (#567).

Complements ``library-call-upgrade``: it flags *any* function that calls
``replace_class_syscall`` (a class-hash upgrade) without an ownership gate,
regardless of where the new class hash comes from. An unauthenticated upgrade
lets anyone swap the contract's code, which also silently reshuffles the storage
layout of the running instance. A stored-owner assertion or Ownable guard closes
it.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "upgrade-authority"

_REPLACE_CLASS = re.compile(r"replace_class_syscall|replace_class\b")
_OWNER_GATE = re.compile(
    r"(?i)assert_only_owner|only_owner|ownable|assert[^;]*owner|get_caller_address"
    r"|_assert_owner|has_role|access_control"
)


class UpgradeAuthority:
    id = "cairo.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            if not _REPLACE_CLASS.search(fn.body):
                continue
            if _OWNER_GATE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    f"'{fn.name}' calls replace_class (class-hash upgrade) with no "
                    f"owner gate; anyone can replace the code and storage layout"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
