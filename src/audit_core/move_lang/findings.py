"""The finding record every Move detector emits.

Same flat, serialisable shape as the other packs, with Move-specific location
fields (``module`` / ``function``). ``category`` references a
:mod:`audit_core.move_lang.taxonomy` id.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    detector: str
    category: str
    severity: str
    confidence: float
    message: str
    file: str = ""
    line: int = 0
    module: str = ""
    function: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
