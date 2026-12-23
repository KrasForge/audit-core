"""Minimal mitigation cut-set over the attack tree (#2090).

``attack_tree_asp`` / ``attack_scenarios`` (#2013) enumerate an attacker's leaf
preconditions and paths. The remediation dual is: *what is the **smallest** set of
guards/fixes that breaks **every** attack path?* — a minimal **hitting set** over
the paths (each fix "hits" the paths whose leaves it neutralizes).

Logos solves it: exactly for the small instances a real attack tree produces, by a
greedy fallback beyond that. Without Logos :func:`minimal_cut_set` raises
``LogosUnavailable`` and the phase reports itself as skipped.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic import logos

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


def minimal_cut_set(paths: list[set[str]]) -> CutSet:
    """The smallest set of mitigations that intersects every path.

    A path with no leaves (unconditionally reachable) means the tree cannot be
    fully cut; it is reported via ``breaks_all`` being satisfiable only when every
    path is non-empty. Exact for small candidate sets, greedy beyond ``_EXACT_LIMIT``.
    """
    result = logos.optimize(
        "cutset", "mitigation-cutset", exact_limit=_EXACT_LIMIT,
        paths=[{"id": str(i), "elements": sorted(path)} for i, path in enumerate(paths)],
    )
    return CutSet(frozenset(result["picked"]), optimal=result["optimal"], method=result["method"])


def paths_from_attack_tree(scenarios: list[dict], *, leaf_key: str = "preconditions") -> list[set[str]]:
    """Extract the leaf-precondition sets from ``attack_scenarios`` output."""
    paths: list[set[str]] = []
    for s in scenarios:
        leaves = s.get(leaf_key) or s.get("leaves") or []
        paths.append({str(x) for x in leaves})
    return paths
