"""Detector: access control & authorization (#566).

An external function that writes a *privileged* storage variable (owner, admin,
fee, treasury, minter, ...) must first authorize the caller, typically via
``get_caller_address()`` compared against a stored owner or an Ownable guard.
This detector flags a privileged storage write whose function performs no such
caller check.
"""

from __future__ import annotations

import re

from audit_core.cairo.checks import _common
from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding

_CATEGORY = "access-control"

_PRIV_WRITE = re.compile(
    r"self\.(owner|pending_owner|admin|governance|governor|treasury|fee|fees"
    r"|fee_recipient|minter|authority|guardian|whitelist|paused|implementation)"
    r"\w*\.write\s*\("
)
_CALLER_CHECK = re.compile(
    r"(?i)get_caller_address|only_owner|assert_only|ownable|_assert_owner"
    r"|assert_owner|caller_is|access_control|has_role"
)


class AccessControl:
    id = "cairo.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.function_spans(ctx):
            m = _PRIV_WRITE.search(fn.body)
            if not m:
                continue
            if _CALLER_CHECK.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    f"'{fn.name}' mutates privileged storage '{m.group(1)}' with no "
                    f"caller/ownership check"
                ),
                file=fn.file,
                line=fn.line,
                function=fn.name,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
