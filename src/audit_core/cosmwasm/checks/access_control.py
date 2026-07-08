"""Detector: access control on execute variants (#573).

Beyond the ``missing-admin-auth`` check (privileged *config* mutation on
instantiate/admin state), every execute variant that moves value or dispatches a
privileged sub-message must gate on ``info.sender``. This detector flags an
execute match arm that sends a ``BankMsg`` / ``WasmMsg`` or mints / burns with no
authorization check on the caller.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "access-control"

_SENSITIVE = re.compile(
    r"BankMsg::Send|WasmMsg::Execute|CosmosMsg|\bmint\b|\bburn\b|"
    r"\btransfer\b|\bslash\b"
)


class AccessControl:
    id = "cosmwasm.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for arm in _common.execute_arms(ctx):
            body = arm.body
            if not _SENSITIVE.search(body):
                continue
            if _common.AUTH.search(body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.45,
                message=(
                    f"execute arm '{arm.variant}' moves value / dispatches a "
                    f"privileged message with no info.sender authorization check"
                ),
                file=arm.file,
                line=arm.line,
                handler=arm.variant,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
