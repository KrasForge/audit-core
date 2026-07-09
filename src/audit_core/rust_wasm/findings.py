"""The finding record every rust_wasm detector emits.

One flat, serialisable shape so findings from the static detectors and any
wrapped tools fold into the same list. ``category`` references a
:mod:`audit_core.rust_wasm.taxonomy` id; ``confidence`` is a 0..1 estimate of
how likely the finding is a true positive.

The shape mirrors the Solana pack's :class:`Finding`; the Anchor-specific
``instruction`` slot is generalised to a free-form ``context`` string (usually
the enclosing function or contract name).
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
    context: str = ""      # enclosing fn / contract name, if applicable

    def to_dict(self) -> dict:
        return asdict(self)
