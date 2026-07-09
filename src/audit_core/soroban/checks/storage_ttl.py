"""Detector: storage TTL / archival handling.

Persistent and temporary storage entries have a time-to-live: once it lapses the
entry is archived and a subsequent read sees it as absent, silently resetting
state. A function that writes (or reads) a persistent/temporary entry should
extend its TTL via ``extend_ttl``. This flags tiered storage access in a
function body that carries no ``extend_ttl`` (or archival ``has``) call.
Instance storage shares the contract's TTL and is not flagged.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "storage-ttl-archival"

_TIERED_ACCESS = re.compile(
    r"\.\s*(?P<tier>persistent|temporary)\s*\(\s*\)\s*\.\s*"
    r"(?P<op>set|get|update)\s*\("
)
_TTL_HANDLED = re.compile(r"extend_ttl\s*\(")


class StorageTtlArchival:
    id = "soroban.storage-ttl-archival"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            m = _TIERED_ACCESS.search(fn.body)
            if m is None:
                continue
            if _TTL_HANDLED.search(fn.body):
                continue  # TTL extended somewhere in the same function
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"{m.group('tier')} storage {m.group('op')} in '{fn.name}' "
                    f"without extend_ttl; the entry can expire and read as absent"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = StorageTtlArchival()
register(DETECTOR)
