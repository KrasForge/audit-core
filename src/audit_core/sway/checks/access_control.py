"""Detector: access control & authorization.

An exported ABI method that mutates contract storage but performs no
caller/owner authorization check can be invoked by anyone. We flag ABI methods
that write storage and carry no auth guard (predicate/script ``main()`` is
skipped -- it has no ABI-caller concept).
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "access-control"

# Names that read as harmless / non-privileged so we don't over-flag.
_BENIGN = re.compile(r"^(new|default|init(ialize)?|deposit|get_|query_|view_|read_)", re.I)


class AccessControl:
    id = "sway.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.impl_type.startswith("<"):
                continue  # predicate/script main(): no ABI-caller concept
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
                    f"exported '{fn.name}' mutates storage without a caller/owner "
                    f"authorization check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
