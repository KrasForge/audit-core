"""Detector: admin / access control on privileged setters.

Privileged configuration functions - ``set_admin``, ``set_config``, ``pause`` /
``unpause``, ``set_fee`` and friends - mutate admin-only state and must gate on
the stored admin identity. When such a setter writes storage without any
authorization site (no ``require_auth``, no comparison against a stored admin),
any caller can seize or reconfigure the contract. This flags those ungated
privileged setters.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "admin-access-control"

# Function names that conventionally perform a privileged configuration change.
_PRIV_FN = re.compile(
    r"^(?:set_|pause$|unpause$|grant_|revoke_|add_admin|remove_admin"
    r"|initialize$|init$|upgrade$)"
)
_STORAGE_WRITE = re.compile(r"storage\s*\(\s*\)[^;{}]*\.\s*(?:set|remove|update)\s*\(")
# A comparison against a stored admin/owner also gates the call.
_ADMIN_COMPARE = re.compile(
    r"(?:admin|owner|authority|governance|manager|operator)\w*"
    r"\s*(?:==|!=)|\.\s*require_auth"
)


class AdminAccessControl:
    id = "soroban.admin-access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if not _PRIV_FN.search(fn.name):
                continue
            if not _STORAGE_WRITE.search(fn.body):
                continue
            if fn.requires_auth or _ADMIN_COMPARE.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"privileged setter '{fn.name}' mutates admin state with no "
                    f"auth or admin-identity check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = AdminAccessControl()
register(DETECTOR)
