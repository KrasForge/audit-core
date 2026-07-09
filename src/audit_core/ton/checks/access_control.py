"""Detector: access control & authorization.

A message entrypoint (``recv_internal`` in FunC, ``receive``/``bounced`` in
Tact) that mutates persistent contract state but performs no owner/admin
authorization check can be driven by anyone. We flag entrypoints that mutate
state and carry no owner-style auth guard (``recv_external`` and get-methods
are skipped: external messages are self-authenticated by the wallet's own key
material, and get-methods run off-chain and cannot persist a state change).
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "access-control"

# Names that read as harmless / non-privileged so we don't over-flag.
_BENIGN = re.compile(r"^(new|default|init(ialize)?|deposit|get_|query_|view_|read_)", re.I)

_MUTATION_KINDS = frozenset({"recv_internal", "receive", "bounced"})


class AccessControl:
    id = "ton.access-control"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.entry_points(ctx):
            if fn.kind not in _MUTATION_KINDS:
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
                    f"'{fn.name}' mutates persistent state without an "
                    f"owner/admin authorization check"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = AccessControl()
register(DETECTOR)
