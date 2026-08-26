"""The finding record every Circom detector emits.

One flat, serialisable shape so the pack's own checks and the wrapped
circomspect run fold into the same list. ``category`` references a
:mod:`audit_core.circom.taxonomy` id; ``confidence`` is a 0..1 estimate of how
likely the finding is a true positive.

Deliberately identical in shape to the chain packs' ``Finding`` — that shape is
``pack_bridge``'s contract, and matching it is what lets circuit findings reach
p7 severity with no bridge change. ``context`` carries the enclosing template.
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
    file: str = ""         # circuit-relative source path, if known
    line: int = 0          # 1-indexed line, 0 if unknown
    context: str = ""      # enclosing template / function, if applicable

    def to_dict(self) -> dict:
        return asdict(self)
