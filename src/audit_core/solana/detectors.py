"""Detector contract and registry for the Solana pack.

A detector is any callable that, given a :class:`DetectorContext`, returns a
list of :class:`~audit_core.solana.findings.Finding`. Detectors register
themselves with :func:`register` so the pack can run the whole set without
importing each module by hand; :func:`run_all` executes them and concatenates
their findings.

This is deliberately tiny: the seam only needs a stable contract, not a
framework. The richer context (parsed IDL, indexed source) is filled in by the
fingerprint step and consumed here.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from audit_core.solana.findings import Finding


@dataclass
class SourceFile:
    """One indexed Rust source file: its program-relative path and text."""

    path: str
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class DetectorContext:
    """Everything a detector may read.

    ``idl`` is an :class:`audit_core.solana.idl.Idl` when an Anchor IDL was
    available (typed as ``object`` here to keep this module import-light), and
    ``sources`` is the indexed Rust source of the program under audit.
    """

    program_dir: Path
    idl: object | None = None
    sources: list[SourceFile] = field(default_factory=list)
    # Per-instance parse cache (keyed by kind), so the ten detectors parse the
    # source once. Tied to this object's lifetime to avoid id() reuse aliasing.
    _parse_cache: dict[str, Any] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    @classmethod
    def from_sources(
        cls, program_dir: Path, files: list[tuple[str, str]], idl: object | None = None
    ) -> DetectorContext:
        return cls(
            program_dir=program_dir,
            idl=idl,
            sources=[SourceFile(p, t) for p, t in files],
        )


class Detector(Protocol):
    id: str
    category: str

    def run(self, ctx: DetectorContext) -> list[Finding]: ...


DetectorFn = Callable[[DetectorContext], list[Finding]]

_REGISTRY: dict[str, Detector] = {}


def register(detector: Detector) -> Detector:
    """Register *detector* by its id. Idempotent for the same object; raises on
    a duplicate id from a different detector so collisions surface early."""
    existing = _REGISTRY.get(detector.id)
    if existing is not None and existing is not detector:
        raise ValueError(f"duplicate detector id: {detector.id!r}")
    _REGISTRY[detector.id] = detector
    return detector


def all_detectors() -> list[Detector]:
    """Registered detectors, sorted by id for stable output."""
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def run_all(ctx: DetectorContext) -> list[Finding]:
    """Run every registered detector and concatenate their findings."""
    findings: list[Finding] = []
    for det in all_detectors():
        findings.extend(det.run(ctx))
    return findings
