"""Phase 1 - Fork-delta analysis: the offline fork-base registry.

Contest and production codebases are overwhelmingly forks of battle-tested
protocols (Uniswap, OpenZeppelin, Solmate, ...) with custom modifications, and
most real findings live in those modifications rather than in the audited-to-
death base. Fork-delta analysis identifies the canonical upstream a contract was
forked from and, in later stages, diffs against it so the review starts on the
changed code.

This module ships the registry itself: a curated set of canonical upstreams,
each contract described by its public function signatures (from which the 4-byte
selector set is derived with the same keccak primitive used elsewhere) and an
optional normalised source hash. Later stages match in-scope contracts against
this registry and extract the delta.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path

from audit_core.keccak import function_selector


def registry_root() -> Path:
    """Directory holding the shipped fork-base descriptors."""
    return Path(str(resources.files("audit_core") / "json" / "forkbases"))


@dataclass(frozen=True)
class ForkBaseContract:
    """One canonical contract in a fork base, keyed by its selector set."""

    name: str
    signatures: tuple[str, ...]
    selectors: tuple[str, ...]
    source_hash: str = ""

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "signatures": list(self.signatures),
            "selectors": list(self.selectors),
            "sourceHash": self.source_hash,
        }


@dataclass(frozen=True)
class ForkBase:
    """A canonical upstream at a specific version (e.g. uniswap-v2-core@1.0.0)."""

    name: str
    version: str
    source_url: str
    contracts: tuple[ForkBaseContract, ...]

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}"

    @property
    def selectors(self) -> frozenset[str]:
        """Union of every contract's selector set."""
        return frozenset(s for c in self.contracts for s in c.selectors)

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "version": self.version,
            "sourceUrl": self.source_url,
            "contracts": [c.to_dict() for c in self.contracts],
        }


def _selectors_for(signatures: tuple[str, ...]) -> tuple[str, ...]:
    """Derive the ordered, de-duplicated 4-byte selector set for signatures."""
    out: list[str] = []
    for sig in signatures:
        sel = function_selector(sig)
        if sel not in out:
            out.append(sel)
    return tuple(out)


def _parse_base(data: dict) -> ForkBase:
    contracts: list[ForkBaseContract] = []
    for c in data.get("contracts", []):
        if not isinstance(c, dict):
            continue
        sigs = tuple(s for s in c.get("signatures", []) if isinstance(s, str))
        contracts.append(ForkBaseContract(
            name=c.get("name", ""),
            signatures=sigs,
            selectors=_selectors_for(sigs),
            source_hash=c.get("sourceHash", ""),
        ))
    return ForkBase(
        name=data.get("name", ""),
        version=str(data.get("version", "")),
        source_url=data.get("sourceUrl", ""),
        contracts=tuple(contracts),
    )


@lru_cache(maxsize=1)
def load_fork_bases() -> tuple[ForkBase, ...]:
    """Load every shipped fork base, sorted by ``name@version`` key.

    Selector sets are derived at load time from the stored signatures, so the
    descriptors stay human-readable and match the selectors produced elsewhere.
    """
    root = registry_root()
    bases: list[ForkBase] = []
    if root.is_dir():
        for path in sorted(root.glob("*.json")):
            try:
                data = json.loads(path.read_text())
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("name"):
                bases.append(_parse_base(data))
    return tuple(sorted(bases, key=lambda b: b.key))


def fork_base_index() -> dict[str, ForkBase]:
    """Map of ``name@version`` to :class:`ForkBase`."""
    return {b.key: b for b in load_fork_bases()}
