"""Detector: migrate() authorization / unsafe migration.

A CosmWasm ``migrate`` entry point should verify it is migrating the expected
contract and version before mutating state (the cw2 ``get_contract_version`` /
``set_contract_version`` pattern, plus a name/version guard). A migrate that
changes state with no such check performs an unsafe migration. This detector
flags a migrate handler that writes state without any version/name guard.
"""

from __future__ import annotations

import re

from audit_core.cosmwasm.checks import _common
from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding

_CATEGORY = "migrate-auth"

_MUTATE = re.compile(r"\.save\s*\(|\.update\s*\(|\.remove\s*\(")
_GUARD = re.compile(
    r"get_contract_version|set_contract_version|CONTRACT_NAME|CONTRACT_VERSION|"
    r"ensure|ensure_eq!|assert|cw2::|require"
)


class MigrateAuth:
    id = "cosmwasm.migrate-auth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            found = _common.fn_body(sf.text, "migrate")
            if found is None:
                continue
            body, line = found
            if not _MUTATE.search(body):
                continue
            if _GUARD.search(body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    "migrate() mutates state with no version/name guard "
                    "(get_contract_version / ensure); unsafe migration"
                ),
                file=sf.path,
                line=line,
                handler="migrate",
            ))
        return findings


DETECTOR = MigrateAuth()
register(DETECTOR)
