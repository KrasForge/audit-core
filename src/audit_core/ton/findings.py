"""The finding record every TON detector emits.

One flat, serialisable shape so findings from the static detectors and any
wrapped tools fold into the same list. ``category`` references a
:mod:`audit_core.ton.taxonomy` id; ``confidence`` is a 0..1 estimate of how
likely the finding is a true positive.

The shape mirrors the rust_wasm / Stylus / Soroban / Sway packs' ``Finding``;
``context`` is a free-form string (usually the enclosing entrypoint / function
name, and for Tact the ``Contract.member`` it was recovered from).
"""

from __future__ import annotations

from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    detector: str          # detector id that produced this
    category: str          # taxonomy category id
    severity: str          # "high" | "medium" | "low" | "info"
    confidence: float      # 0.0 .. 1.0
    message: str           # one-line human summary
    file: str = ""         # program-relative source path, if known
    line: int = 0          # 1-indexed line, 0 if unknown
    context: str = ""      # enclosing fn / entrypoint name, if applicable

    def to_dict(self) -> dict:
        return asdict(self)
