"""Detector: upgrade / governance authority.

A Plutus script is immutable once its hash is derived and an address built
from it -- there is no on-chain upgrade. "Upgradeability" on Cardano is always
a hand-rolled indirection: a validator parameterized with (or reading from a
datum) a script hash / policy id / admin credential that downstream logic
trusts, with a separate path to swap that value. If that swap path is not
gated by a signer/governance check, anyone can repoint the trusted hash. We
flag handlers with upgrade/authority-swap signals and no signer check.
"""

from __future__ import annotations

from audit_core.cardano import source
from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "upgrade-authority"


class UpgradeAuthority:
    id = "cardano.upgrade-authority"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.handler_functions(ctx):
            hay = fn.name + "\n" + fn.body
            if not source.UPGRADE_SIGNAL_RE.search(hay):
                continue
            if _common.has_signer_check(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    f"{fn.purpose} handler on validator '{fn.validator}' swaps a "
                    f"trusted script hash / policy id / admin credential with no "
                    f"signer check"
                ),
                file=fn.file,
                line=fn.line,
                context=f"{fn.validator}.{fn.name}",
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
