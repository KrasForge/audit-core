"""Detector: Sui object ownership / transfer bugs.

A Sui object shared with ``share_object`` should generally not also carry the
``store`` ability: a shared object with ``store`` can be wrapped inside another
object and thereby removed from shared state (the "wrapped object escape"), and
it can be moved with ``public_transfer`` by anyone. This detector flags a
key+store object type that is shared in its module.
"""

from __future__ import annotations

from audit_core.move_lang.checks import _common
from audit_core.move_lang.detectors import DetectorContext, register
from audit_core.move_lang.findings import Finding
from audit_core.move_lang.source import parse_transfers

_CATEGORY = "sui-object-ownership"


class SuiObjectOwnership:
    id = "move.sui-object-ownership"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        if ctx.chain not in ("sui", "generic"):
            return []
        transfers = parse_transfers(ctx.sources)
        shared_modules = {t["module"] for t in transfers if t["ownership"] == "shared"}
        if not shared_modules:
            return []

        findings: list[Finding] = []
        for s in _common.structs(ctx):
            if not s.is_sui_object or "store" not in s.abilities:
                continue
            if s.module not in shared_modules:
                continue
            findings.append(Finding(
                detector=self.id,
                category=self.category,
                severity="high",
                confidence=0.5,
                message=(
                    f"object '{s.name}' is shared but has the 'store' ability; "
                    f"it can be wrapped out of shared state or public_transferred"
                ),
                file=s.file,
                line=s.line,
                module=s.module,
            ))
        return findings


DETECTOR = SuiObjectOwnership()
register(DETECTOR)
