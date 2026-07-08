"""Detector: upgrade / code-replacement authority (#614).

A code-replacement or upgrade entrypoint (set_code_hash, migrate, replace code,
...) that is not gated by an owner/governance check lets anyone swap the
contract's logic. We flag upgrade-shaped functions with no auth guard.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "upgrade-authority"

_UPGRADE = re.compile(
    r"\b(set_code_hash|set_code|replace_code|upgrade|migrate|update_program|"
    r"set_contract|deploy_code|delegate_call_upgrade)\b",
    re.IGNORECASE,
)


class UpgradeAuthority:
    id = "rust_wasm.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.name + "\n" + fn.body
            if not _UPGRADE.search(hay):
                continue
            if _common.has_auth_guard(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.6,
                message=(
                    f"'{fn.name}' replaces/upgrades contract code without an "
                    f"owner/governance check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
