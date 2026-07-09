"""Detector: critical state in temporary storage.

Soroban has three storage tiers. ``temporary()`` entries are evicted
*permanently* once their TTL lapses — unlike ``persistent()`` state, which can be
restored from archival. Writing a balance / amount-like value to temporary
storage therefore risks it silently vanishing, resetting accounting. We flag a
``.temporary().set(...)`` whose key or value is critical (amount-like).

Distinct from ``storage-ttl-archival`` (which is about not *extending* TTL); this
is about choosing the wrong storage *tier* for critical state.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "temporary-storage-critical"

_TEMP_SET = re.compile(r"\.temporary\(\)\.set\(")
_CRITICAL = re.compile(
    r"\b(balance|amount|shares?|deposit|debt|collateral|reserve|supply|stake|"
    r"owner|admin|authority|allowance)\w*",
    re.IGNORECASE,
)


class TemporaryStorageCritical:
    id = "soroban.temporary-storage-critical"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            for i, raw in enumerate(fn.body.splitlines()):
                line = raw.strip()
                if line.startswith("//"):
                    continue
                if _TEMP_SET.search(line) and _CRITICAL.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"'{fn.name}' stores critical/amount-like state in "
                            f"temporary storage; use persistent() (temporary "
                            f"entries are evicted permanently on TTL lapse)"
                        ),
                        file=fn.file,
                        line=fn.line + i,
                        context=fn.name,
                    ))
                    break
        return findings


DETECTOR = TemporaryStorageCritical()
register(DETECTOR)
