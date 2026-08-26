"""Circuit source loading for the Circom pack.

Draws from :func:`audit_core.phases.p1_fingerprinting.fork_delta.gather_circuit_sources`
rather than walking the tree again, so the pack, the p3 circomspect wrapper and
the `/doctor` applicability check all agree on which `*.circom` files are the
target's own. That selector carries `zk_provenance`'s vendored / test / mock
filter (#2938, #2940): a bundled circomlib template is a dependency, not the
audited artifact, and reporting findings in one spends the auditor's attention
on code the engagement does not cover. (#3706)
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class SourceFile:
    """One indexed circuit file: its circuit-relative path and text."""

    path: str
    text: str

    @property
    def lines(self) -> list[str]:
        return self.text.splitlines()


def load_circuits(circuit_dir: Path) -> list[SourceFile]:
    """Every in-scope `*.circom` source under *circuit_dir*."""
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        gather_circuit_sources,
    )

    return [SourceFile(p, t) for p, t in gather_circuit_sources(Path(circuit_dir))]
