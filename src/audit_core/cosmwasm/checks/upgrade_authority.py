"""Detector: upgrade authority / state-version migration (#575).

Complementary to ``migrate-auth`` (which flags a migrate that mutates state with
no guard at all): a migrate entry point must bump the stored contract version
with ``set_contract_version`` so a later migrate can gate on it and so state is
not left at a stale version. This detector flags a ``migrate`` handler that does
not call ``set_contract_version`` — the version is never advanced.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "upgrade-authority"

_SET_VERSION = re.compile(r"set_contract_version")


class UpgradeAuthority:
    id = "cosmwasm.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            found = _common.fn_body(sf.text, "migrate")
            if found is None:
                continue
            body, line = found
            if _SET_VERSION.search(body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.45,
                message=(
                    "migrate() never calls set_contract_version; the stored "
                    "contract version is not advanced, leaving state unmigrated"
                ),
                file=sf.path,
                line=line,
                handler="migrate",
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
