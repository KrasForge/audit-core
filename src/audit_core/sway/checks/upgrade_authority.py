"""Detector: upgrade / proxy authority.

FuelVM contracts are immutable once deployed, but a program can implement a
proxy pattern by hand (a storage-held target ``ContractId`` plus a dispatcher
that forwards calls via ``abi(Trait, target)``). An upgrade/proxy-admin
entrypoint that is not gated by an owner/governance check lets anyone swap
which contract future calls are forwarded to. We flag upgrade-shaped methods
with no auth guard.
"""

from __future__ import annotations

from audit_core.sway import source
from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "upgrade-authority"


class UpgradeAuthority:
    id = "sway.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            hay = fn.name + "\n" + fn.body
            if not source.UPGRADE_SIGNAL_RE.search(hay):
                continue
            if _common.has_auth_guard(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.6,
                message=(
                    f"'{fn.name}' replaces/upgrades the target contract without "
                    f"an owner/governance check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
