"""Detector: upgrade authority & Wasm migration.

``env.deployer().update_current_contract_wasm`` swaps the running contract's
code. Reachable without an authorization gate, it lets anyone replace the
contract under its users. This flags a function that calls
``update_current_contract_wasm`` but performs no ``require_auth`` in its body,
so no admin identity gates the upgrade.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "upgrade-authority"

_UPGRADE = re.compile(r"update_current_contract_wasm\s*\(")


class UpgradeAuthority:
    id = "soroban.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not _UPGRADE.search(fn.body):
                continue
            if fn.requires_auth:
                continue  # gated by require_auth on the acting address
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.6,
                message=(
                    f"'{fn.name}' calls update_current_contract_wasm without a "
                    f"require_auth gate; anyone can swap the contract code"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
