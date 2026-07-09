"""Detector: access control & authorization (#611).

An exported function that mutates contract state but performs no caller/owner
authorization check can be invoked by anyone. We flag ``pub`` functions that
write state and carry no auth guard.
"""

from __future__ import annotations

import re

from audit_core.rust_wasm.checks import _common
from audit_core.rust_wasm.detectors import DetectorContext, register
from audit_core.rust_wasm.findings import Finding

_CATEGORY = "access-control"

# Names that read as harmless / non-privileged so we don't over-flag.
_BENIGN = re.compile(r"^(new|default|init(ialize)?|deposit|get_|query_|view_)", re.I)


class AccessControl:
    id = "rust_wasm.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if _BENIGN.match(fn.name):
                continue
            if not _common.mutates_state(fn.body):
                continue
            if _common.has_auth_guard(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"exported '{fn.name}' mutates state without a caller/owner "
                    f"authorization check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
