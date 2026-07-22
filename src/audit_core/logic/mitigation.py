"""Minimal mitigation cut-set over the attack tree (#2090).

``attack_tree_asp`` / ``attack_scenarios`` (#2013) enumerate an attacker's leaf
preconditions and paths. The remediation dual is: *what is the **smallest** set of
guards/fixes that breaks **every** attack path?* — a minimal **hitting set** over
the paths (each fix "hits" the paths whose leaves it neutralizes).

This is the pure-Python solver (exact for the small instances a real attack tree
produces, greedy fallback beyond that); clingo does it optimally at scale when
present, but the algorithm — not the binary — is the deliverable, so it ships
under graceful degradation.
"""

from __future__ import annotations

from dataclasses import dataclass
from itertools import combinations

# Above this many candidate leaves, the exact search is skipped for the greedy
# approximation (recorded), so a pathological tree never hangs.
_EXACT_LIMIT = 20


@dataclass(frozen=True, slots=True)
class CutSet:
    """A set of mitigations that breaks every attack path."""

    mitigations: frozenset[str]
    optimal: bool
    method: str

    def breaks_all(self, paths: list[set[str]]) -> bool:
        return all(self.mitigations & path for path in paths)

    def to_dict(self) -> dict:
        return {
            "mitigations": sorted(self.mitigations),
            "size": len(self.mitigations),
            "optimal": self.optimal,
            "method": self.method,
        }


def _greedy(paths: list[set[str]]) -> frozenset[str]:
    remaining = [set(p) for p in paths if p]
    chosen: set[str] = set()
    while remaining:
        # Pick the leaf that hits the most still-uncovered paths.
        counts: dict[str, int] = {}
        for p in remaining:
            for leaf in p:
                counts[leaf] = counts.get(leaf, 0) + 1
        best = max(counts, key=lambda k: (counts[k], k))
        chosen.add(best)
        remaining = [p for p in remaining if best not in p]
    return frozenset(chosen)


def minimal_cut_set(paths: list[set[str]]) -> CutSet:
    """The smallest set of mitigations that intersects every path.

    A path with no leaves (unconditionally reachable) means the tree cannot be
    fully cut; it is reported via ``breaks_all`` being satisfiable only when every
    path is non-empty. Exact for small candidate sets, greedy beyond ``_EXACT_LIMIT``.
    """
    nonempty = [p for p in paths if p]
    if not nonempty:
        return CutSet(frozenset(), optimal=True, method="trivial")

    candidates = sorted(set().union(*nonempty))
    if len(candidates) > _EXACT_LIMIT:
        return CutSet(_greedy(nonempty), optimal=False, method="greedy")

    # Exact: smallest k such that some k-subset hits every path.
    for k in range(1, len(candidates) + 1):
        for combo in combinations(candidates, k):
            cut = set(combo)
            if all(cut & path for path in nonempty):
                return CutSet(frozenset(cut), optimal=True, method="exact")
    return CutSet(frozenset(candidates), optimal=True, method="exact")  # pragma: no cover


def paths_from_attack_tree(scenarios: list[dict], *, leaf_key: str = "preconditions") -> list[set[str]]:
    """Extract the leaf-precondition sets from ``attack_scenarios`` output."""
    paths: list[set[str]] = []
    for s in scenarios:
        leaves = s.get(leaf_key) or s.get("leaves") or []
        paths.append({str(x) for x in leaves})
    return paths
