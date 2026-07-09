"""Detector: missing #[storage(write)] attribute.

A function that writes contract storage (``storage.x.write(...)``, a
``StorageMap``/``StorageVec`` mutator, ...) but whose attribute list carries no
``#[storage(write)]`` disagrees with what it actually does; forc's own
type-checker normally catches this at compile time, but an auditor working
offline (no ``forc`` on PATH) benefits from the same signal as a static lead.
We flag a function whose body mutates storage but is not attributed
``#[storage(write)]``.
"""

from __future__ import annotations

from audit_core.sway.checks import _common
from audit_core.sway.detectors import DetectorContext, register
from audit_core.sway.findings import Finding

_CATEGORY = "missing-storage-attr"


class MissingStorageAttr:
    id = "sway.missing-storage-attr"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if fn.storage_write:
                continue
            if not _common.mutates_state(fn.body):
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.55,
                message=(
                    f"'{fn.name}' writes storage but is not attributed "
                    f"#[storage(write)]"
                ),
                file=fn.file,
                line=fn.line,
                context=fn.name,
            ))
        return findings


DETECTOR = MissingStorageAttr()
register(DETECTOR)
