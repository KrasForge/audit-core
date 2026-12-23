"""Minimal mitigation cut-set over the attack tree (#2090).

``attack_tree_asp`` / ``attack_scenarios`` (#2013) enumerate an attacker's leaf
preconditions and paths. The remediation dual is: *what is the **smallest** set of
guards/fixes that breaks **every** attack path?* — a minimal **hitting set** over
the paths (each fix "hits" the paths whose leaves it neutralizes).

Logos solves it (AUDIT-210). This module only states the problem and checks that
the answer really cuts every path.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core import logos_client

# Above this many candidate leaves, the exact search is skipped for the greedy
# approximation (recorded), so a pathological tree never hangs.
EXACT_LIMIT = 20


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


def minimal_cut_set(paths: list[set[str]]) -> CutSet:
    """The smallest set of mitigations that intersects every path, from Logos.

    Raises :class:`~audit_core.logos_client.LogosUnavailable` when there is no
    answer. A path with no leaves is unconditionally reachable and cannot be cut;
    it is left out here and the caller reports it as uncuttable. Past
    ``EXACT_LIMIT`` candidates the answer is greedy and says so.
    """
    nonempty = [p for p in paths if p]
    if not nonempty:
        return CutSet(frozenset(), optimal=True, method="trivial")
    # Numbered in sorted order: the leaves are prose of any length, Logos takes
    # 300 characters, and its tie-breaks follow the names.
    leaves = sorted(set().union(*nonempty))
    name = {leaf: f"{i:06d}" for i, leaf in enumerate(leaves)}
    result = logos_client.solve_opt({
        "name": "mitigation-cutset", "kind": "cutset", "exact_limit": EXACT_LIMIT,
        "paths": [{"id": str(n), "elements": sorted(name[leaf] for leaf in p)}
                  for n, p in enumerate(nonempty)],
    })
    cut = CutSet(frozenset(leaves[int(n)] for n in result["picked"]),
                 optimal=bool(result["optimal"]), method=str(result["method"]))
    if not cut.breaks_all(nonempty):
        raise logos_client.LogosUnavailable("Logos returned a set that leaves a path open")
    return cut


def paths_from_attack_tree(scenarios: list[dict], *, leaf_key: str = "preconditions") -> list[set[str]]:
    """Extract the leaf-precondition sets from ``attack_scenarios`` output."""
    paths: list[set[str]] = []
    for s in scenarios:
        leaves = s.get(leaf_key) or s.get("leaves") or []
        paths.append({str(x) for x in leaves})
    return paths
