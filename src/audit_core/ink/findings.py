"""The finding record every ink! detector emits."""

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
    message_name: str = ""

    def to_dict(self) -> dict:
        return asdict(self)
