"""Detector contract and registry for the Move pack.

Mirrors the Solana pack's tiny detector seam: a detector is a callable that,
given a :class:`DetectorContext`, returns a list of
:class:`~audit_core.move_lang.findings.Finding`. The context carries the target
chain (``aptos`` / ``sui`` / ``generic``) and the indexed Move source.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from audit_core.move_lang.findings import Finding


@dataclass
class SourceFile:
    path: str
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


@dataclass
class DetectorContext:
    package_dir: Path
    chain: str = "generic"  # aptos | sui | generic
    sources: list[SourceFile] = field(default_factory=list)
    # Per-instance parse cache (keyed by kind); tied to this object's lifetime
    # to avoid id() reuse aliasing across ephemeral contexts.
    _parse_cache: dict[str, Any] = field(
        default_factory=dict, init=False, repr=False, compare=False)

    @classmethod
    def from_sources(
        cls, package_dir: Path, files: list[tuple[str, str]], chain: str = "generic"
    ) -> DetectorContext:
        return cls(
            package_dir=package_dir,
            chain=chain,
            sources=[SourceFile(p, t) for p, t in files],
        )


class Detector(Protocol):
    id: str
    category: str

    def run(self, ctx: DetectorContext) -> list[Finding]: ...


_REGISTRY: dict[str, Detector] = {}


def register(detector: Detector) -> Detector:
    existing = _REGISTRY.get(detector.id)
    if existing is not None and existing is not detector:
        raise ValueError(f"duplicate detector id: {detector.id!r}")
    _REGISTRY[detector.id] = detector
    return detector


def all_detectors() -> list[Detector]:
    return [_REGISTRY[k] for k in sorted(_REGISTRY)]


def run_all(ctx: DetectorContext) -> list[Finding]:
    findings: list[Finding] = []
    for det in all_detectors():
        findings.extend(det.run(ctx))
    return findings
