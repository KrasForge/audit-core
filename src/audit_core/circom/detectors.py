"""Detector contract and registry for the Circom pack.

A detector is any object with a stable ``id``/``category`` that, given a
:class:`DetectorContext`, returns a list of
:class:`~audit_core.circom.findings.Finding`. Detectors register themselves with
:func:`register` so the pack can run the whole set without importing each module
by hand; :func:`run_all` executes them and concatenates their findings.

The context carries the parsed :class:`~audit_core.circom.circuit.Circuit`
alongside the raw sources: a circuit's interface is recoverable (templates,
signals, the `component main` public list) and every check here needs it, so it
is parsed once per run rather than per detector.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

from audit_core.circom.circuit import Circuit, parse_sources
from audit_core.circom.findings import Finding


@dataclass
class SourceFile:
    """One indexed circuit file: its circuit-relative path and text."""

    path: str
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class DetectorContext:
    """Everything a detector may read: the circuit directory, its sources, and
    the parsed circuit structure."""

    circuit_dir: Path
    sources: list[SourceFile] = field(default_factory=list)
    circuit: Circuit = field(default_factory=Circuit)

    @classmethod
    def from_sources(
        cls, circuit_dir: Path, files: list[tuple[str, str]]
    ) -> DetectorContext:
        return cls(
            circuit_dir=circuit_dir,
            sources=[SourceFile(p, t) for p, t in files],
            circuit=parse_sources(files),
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
