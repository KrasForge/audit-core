"""Detector contract and registry for the TON pack.

A detector is any object with a stable ``id``/``category`` that, given a
:class:`DetectorContext`, returns a list of
:class:`~audit_core.ton.findings.Finding`. Detectors register themselves with
:func:`register` so the pack can run the whole set without importing each
module by hand; :func:`run_all` executes them and concatenates their findings.

This mirrors the rust_wasm / Stylus / Soroban / Sway packs' seam almost
verbatim: a TON program has no single canonical interface artefact (a FunC
program is a flat set of global functions; a Tact program is one or more
``contract { ... }`` blocks), so detectors reason over the indexed ``sources``
directly.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from audit_core.ton.findings import Finding


@dataclass
class SourceFile:
    """One indexed TON source file (FunC or Tact): its program-relative path
    and text."""

    path: str
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class DetectorContext:
    """Everything a detector may read: the program directory and its FunC/Tact
    source."""

    program_dir: Path
    sources: list[SourceFile] = field(default_factory=list)
    # Per-instance parse cache (keyed by kind), so the detectors parse the
    # source once. Tied to this object's lifetime to avoid id() reuse aliasing.
    _parse_cache: dict[str, Any] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    @classmethod
    def from_sources(
        cls, program_dir: Path, files: list[tuple[str, str]]
    ) -> DetectorContext:
        return cls(
            program_dir=program_dir,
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
