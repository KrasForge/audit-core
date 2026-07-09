"""Detector: upgrade / proxy authority.

Stylus has no automatic upgradeability, but contracts commonly implement a
proxy pattern by hand (an admin-settable implementation address plus a
``delegate_call`` dispatcher). An upgrade/proxy-admin entrypoint that is not
gated by an owner/governance check lets anyone swap the contract's logic. We
flag upgrade-shaped methods with no auth guard.
"""

from __future__ import annotations

from audit_core.stylus import source
from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "upgrade-authority"


class UpgradeAuthority:
    id = "stylus.upgrade-authority"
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
                    f"'{fn.name}' replaces/upgrades the implementation without "
                    f"an owner/governance check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
