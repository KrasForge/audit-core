"""Detector: capability / access-control leak.

Move enforces access control through unforgeable capability resources: holding a
``MintCap`` or ``AdminCap`` is the authorization. A public function that returns
such a capability hands that authority to any caller, defeating the control.
Capability constructors should be private, or gated behind a check that the
caller already holds the right authority.
"""

from __future__ import annotations

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding

_CATEGORY = "capability-leak"


class CapabilityLeak:
    id = "move.capability-leak"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.visibility not in ("public", "package", "friend"):
                continue
            if not fn.ret or not _common.CAP_NAME.search(fn.ret):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.55,
                message=(
                    f"{fn.visibility} function '{fn.name}' returns a capability "
                    f"'{fn.ret.strip()}', handing authority to the caller"
                ),
                file=fn.file,
                line=fn.line,
                module=fn.module,
                function=fn.name,
            ))
        return findings


DETECTOR = CapabilityLeak()
register(DETECTOR)
