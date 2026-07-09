"""Detector: unbounded storage growth.

Distinct from ``dos-griefing`` (an unbounded *loop inside one call*): here an
exported ``#[public]``/``#[external]`` method grows a persistent storage
collection by one caller-controlled element per call
(``self.field.push(...)`` on a ``StorageVec``) with no cap check anywhere in
the function. Nothing traps in the call that adds the element, but the
collection grows without bound across many calls until a later read/iteration
over it (or the contract's storage footprint itself) bricks the contract for
everyone.
"""

from __future__ import annotations

import re

from audit_core.stylus.checks import _common
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "storage-growth"

_PUSH = re.compile(r"self\.\w+\.push\s*\(")
_CAP = re.compile(
    r"\.len\(\)\s*[<>]=?|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bcap(?:acity)?\b|"
    r"require\([^)]*len|assert[^)]*len",
    re.IGNORECASE,
)


class StorageGrowth:
    id = "stylus.storage-growth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if not _PUSH.search(fn.body):
                continue
            if _CAP.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' grows a storage collection with no size cap; "
                    f"unbounded growth across calls can brick a later "
                    f"read/iteration over it"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = StorageGrowth()
register(DETECTOR)
