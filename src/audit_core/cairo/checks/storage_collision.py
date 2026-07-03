"""Detector: storage-var collisions.

Cairo 1 derives a storage variable's address from its name, so collisions come
from two sources: manual low-level storage access (``storage_write_syscall`` /
``storage_address_from_base`` with a computed address), which bypasses the
automatic layout, and the same variable name declared in more than one
``#[storage]`` struct (component/mixin overlap). This detector flags both.
"""

from __future__ import annotations

import re
from collections import Counter

from audit_core.cairo.detectors import DetectorContext, register
from audit_core.cairo.findings import Finding
from audit_core.cairo.source import parse_storage_vars

_CATEGORY = "storage-collision"

_MANUAL = re.compile(
    r"storage_write_syscall|storage_read_syscall|storage_address_from_base"
    r"|storage_base_address_from_felt252"
)


class StorageCollision:
    id = "cairo.storage-collision"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []

        # Manual low-level storage access.
        for sf in ctx.sources:
            for i, line in enumerate(sf.lines, start=1):
                if line.strip().startswith("//"):
                    continue
                if _MANUAL.search(line):
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="medium",
                        confidence=0.5,
                        message="manual low-level storage access bypasses automatic addressing",
                        file=sf.path,
                        line=i,
                    ))

        # Duplicate storage variable names (component/mixin overlap).
        names = parse_storage_vars(ctx.sources)
        for name, count in Counter(names).items():
            if count >= 2:
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.45,
                    message=(
                        f"storage variable '{name}' is declared {count} times; "
                        f"component/mixin storage may collide"
                    ),
                    file=ctx.sources[0].path if ctx.sources else "",
                ))
        return findings


DETECTOR = StorageCollision()
register(DETECTOR)
