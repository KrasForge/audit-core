"""Detector: upgrade / code-replacement authority.

FunC contracts can replace their own code with `set_code(new_code)` (it takes
effect on the *next* transaction, since the code cell is loaded once at the
start of the current one). An upgrade entrypoint that is not gated by an
owner/governance check lets anyone swap the contract's logic. We flag
upgrade-shaped functions with no auth guard.
"""

from __future__ import annotations

from audit_core.ton import source
from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "upgrade-authority"


class UpgradeAuthority:
    id = "ton.upgrade-authority"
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
                    f"'{fn.name}' replaces the contract code without an "
                    f"owner/governance check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = UpgradeAuthority()
register(DETECTOR)
