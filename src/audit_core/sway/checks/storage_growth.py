"""Detector: unbounded storage growth (#736).

Distinct from ``dos-griefing`` (an unbounded *loop inside one call*): here an
exported ABI method grows a persistent ``StorageVec`` by one caller-controlled
element per call (``storage.field.push(...)``) with no cap check anywhere in
the function. Nothing traps in the call that adds the element, but the vector
grows without bound across many calls until a later read/iteration over it (or
the FuelVM's own storage-slot limits) makes that later call too expensive or
outright bricks it for everyone.
"""

from __future__ import annotations

import re

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "storage-growth"

_PUSH = re.compile(r"storage\s*\.\s*(?P<field>\w+(?:\s*\.\s*\w+)*)\s*\.\s*push\s*\(")
_CAP = re.compile(
    r"\.len\(\)\s*[<>]=?|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bcap(?:acity)?\b|"
    r"require\([^)]*len|assert\([^)]*len",
    re.IGNORECASE,
)


class StorageGrowth:
    id = "sway.storage-growth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.impl_type.startswith("<"):
                continue  # predicate/script main(): no persistent storage
            m = _PUSH.search(fn.body)
            if not m:
                continue
            if _CAP.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' grows storage.{m.group('field')} via .push(...) "
                    f"with no size cap; unbounded growth across calls can make a "
                    f"later read/iteration over it too expensive or brick it"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = StorageGrowth()
register(DETECTOR)
