"""Detector: unbounded persistent storage growth.

Distinct from ``dos-griefing`` (an unbounded *loop inside one call*) and
from ``storage-ttl-archival`` / ``temporary-storage-critical`` (which are
about TTL expiry and choosing the wrong storage *tier*, not growth): here an
exported function reads a persistent ``Vec``/collection out of
``env.storage().persistent()``, appends one caller-controlled element
(``push_back``/``push_front``), and writes it straight back with no size-cap
check anywhere in the function. Nothing traps in the call that appends the
element - the DoS is slow-motion: the collection grows without bound across
many separate calls until a later read/iteration over it (or the underlying
storage-rent/entry-size limit itself) exceeds the resource budget and bricks
whatever entrypoint reads it back, for everyone.
"""

from __future__ import annotations

import re

from audit_core.soroban.checks import _common
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "storage-growth"

_APPEND = re.compile(r"\.\s*push_(?:back|front)\s*\(")
_PERSISTENT_WRITE = re.compile(r"\.\s*persistent\s*\(\s*\)\s*\.\s*set\s*\(")
_CAP = re.compile(
    r"\.len\(\)\s*[<>]=?|MAX_|MAXIMUM|_LIMIT|\blimit\b|\bcap(?:acity)?\b|"
    r"require[^)]*len|assert[^)]*len|panic_with_error",
    re.IGNORECASE,
)


class StorageGrowth:
    id = "soroban.storage-growth"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if not fn.is_pub:
                continue
            if not _APPEND.search(fn.body):
                continue
            if not _PERSISTENT_WRITE.search(fn.body):
                continue
            if _CAP.search(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"'{fn.name}' appends to a persistent collection with no "
                    f"size cap; unbounded growth across calls can brick a "
                    f"later read/iteration over it"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = StorageGrowth()
register(DETECTOR)
