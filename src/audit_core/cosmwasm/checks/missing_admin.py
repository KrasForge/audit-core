"""Detector: missing admin / authorization on execute handlers.

An execute match arm that mutates privileged state (config, admin, owner) must
check the sender against an admin/owner. This detector flags an arm that writes
such state without any authorization check (``info.sender`` comparison,
``ensure_eq!``, ``ADMIN.assert_admin``, ...).
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "missing-admin-auth"

_MUTATE = re.compile(r"\.save\s*\(|\.update\s*\(|\.remove\s*\(")
_PRIVILEGED = re.compile(r"(?i)config|admin|owner|governance|whitelist|paused")


class MissingAdminAuth:
    id = "cosmwasm.missing-admin-auth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for arm in _common.execute_arms(ctx):
            body = arm.body
            if not _MUTATE.search(body):
                continue
            if not _PRIVILEGED.search(body):
                continue
            if _common.AUTH.search(body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"execute arm '{arm.variant}' mutates privileged state with "
                    f"no admin/authorization check"
                ),
                file=arm.file,
                line=arm.line,
                handler=arm.variant,
            ))
        return findings


DETECTOR = MissingAdminAuth()
register(DETECTOR)
