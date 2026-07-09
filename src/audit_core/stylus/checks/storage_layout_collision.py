"""Detector: storage layout collision risk.

Stylus has no automatic upgradeability: a ``#[storage]``/``sol_storage! {}``
struct's field order and types *are* the storage layout, slot-packed the same
way a Solidity contract's state variables are. A contract that combines such a
storage struct with a manually-implemented upgrade/proxy path (an
admin-settable implementation address, a ``migrate`` entrypoint, ...) risks a
layout collision if a future version reorders, retypes, or removes a field:
existing slots get silently reinterpreted. We flag that combination once per
contract as a lead for the auditor to verify layout compatibility across
versions.
"""

from __future__ import annotations

from audit_core.stylus import source
from audit_core.stylus.detectors import DetectorContext, register
from audit_core.stylus.findings import Finding

_CATEGORY = "storage-layout-collision"


class StorageLayoutCollision:
    id = "stylus.storage-layout-collision"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        structs = source.storage_struct_names(ctx.sources)
        if not structs:
            return []
        for sf in ctx.sources:
            m = source.UPGRADE_SIGNAL_RE.search(sf.text)
            if m is None:
                continue
            line = sf.text.count("\n", 0, m.start()) + 1
            return [Finding(
                detector=self.id,
                category=self.category,
                severity="medium",
                confidence=0.4,
                message=(
                    f"storage struct(s) {', '.join(structs)} combined with an "
                    f"upgrade/proxy signal; verify the storage layout is "
                    f"preserved across upgrades to avoid slot collisions"
                ),
                file=sf.path,
                line=line,
            )]
        return []


DETECTOR = StorageLayoutCollision()
register(DETECTOR)
