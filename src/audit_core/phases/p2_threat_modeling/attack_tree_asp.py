"""Phase 2 — attack-tree leaf enumeration via clingo ASP (#2013).

An attack tree (``AttackTree`` in threat-model.json) is an AND/OR decomposition of
an attacker goal into sub-goals and leaf preconditions. "Which minimal sets of
leaves achieve the root?" is an enumeration/search problem — the tree's *cut
sets*, each a concrete attack scenario — which ASP expresses naturally. This
flattens each tree into ``logic/asp/attack_tree.lp`` facts, enumerates the
satisfying leaf-sets with clingo, keeps the subset-minimal ones, and ranks them by
plausibility (weakest leaf's feasibility) then size.

A **new capability, not a Datalog backend** (see ``docs/adr-001``): gated behind
graceful degradation — no-ops with a ``skippedReason`` when ``clingo`` is absent.
"""

from __future__ import annotations

from typing import Any, cast

from audit_core.logic.asp import load as load_asp
from audit_core.models import AttackScenario, AttackScenarios

PROGRAM = "attack_tree"
_MAX_LEAVES = 18  # 2^18 satisfying-set search space cap; larger trees are recorded

try:  # optional accelerator — degrade cleanly when the solver is absent
    import clingo

    HAS_CLINGO = True
except ImportError:  # pragma: no cover - exercised in CI where clingo is absent
    HAS_CLINGO = False

_FEAS_RANK = {"high": 3, "medium": 2, "low": 1}
_RANK_FEAS = {3: "high", 2: "medium", 1: "low"}


def _flatten(root: dict) -> tuple[list[str], dict[int, str], dict[int, int], int]:
    """Walk an attack-tree root → (fact lines, leaf-id→goal, leaf-id→feas-rank, count).

    A mitigated / DEFENSE node is omitted from the achievable leaves so it can't be
    chosen (its branch stays unsatisfiable — a mitigated attack doesn't work).
    """
    lines: list[str] = []
    leaf_goal: dict[int, str] = {}
    leaf_feas: dict[int, int] = {}
    counter = [0]

    def visit(node: dict) -> int:
        nid = counter[0]
        counter[0] += 1
        ntype = str(node.get("type", "OR")).upper()
        children = [c for c in (node.get("children") or []) if isinstance(c, dict)]
        blocked = bool(node.get("mitigated")) or ntype == "DEFENSE"
        if blocked:
            return nid  # emit nothing → unsatisfiable, blocks its branch
        if ntype == "LEAF" or not children:
            leaf_goal[nid] = str(node.get("goal", "")) or f"leaf-{nid}"
            leaf_feas[nid] = _FEAS_RANK.get(str(node.get("feasibility", "")).lower(), 1)
            lines.append(f"leaf({nid}).")
            return nid
        lines.append(f"{'and_node' if ntype == 'AND' else 'or_node'}({nid}).")
        for child in children:
            cid = visit(child)
            lines.append(f"child({nid}, {cid}).")
        return nid

    root_id = visit(root)
    lines.append(f"root({root_id}).")
    return lines, leaf_goal, leaf_feas, len(leaf_goal)


def _enumerate(facts: str) -> list[frozenset[int]]:
    """Every satisfying achieve-set (set of leaf ids) for the tree."""
    ctl = clingo.Control()
    cast("Any", ctl.configuration.solve).models = 0  # all answer sets
    ctl.add("base", [], f"{load_asp(PROGRAM)}\n{facts}")
    ctl.ground([("base", [])])
    out: list[frozenset[int]] = []
    with ctl.solve(yield_=True) as handle:
        for m in handle:
            out.append(frozenset(
                a.arguments[0].number
                for a in m.symbols(shown=True) if a.name == "achieve"))
    return out


def _minimal(sets: list[frozenset[int]]) -> list[frozenset[int]]:
    """Subset-minimal cut sets: drop any set that is a superset of another."""
    uniq = list({s for s in sets if s})
    return [s for s in uniq
            if not any(other < s for other in uniq)]


def run_attack_tree_enumeration(threat_model: dict | None) -> AttackScenarios:
    """Enumerate minimal attack scenarios per attack tree in *threat_model* (#2013).

    Reads ``attackTrees`` from a threat-model.json payload. No-ops (status
    ``skipped``) when clingo is absent.
    """
    trees = [t for t in (threat_model or {}).get("attackTrees") or []
             if isinstance(t, dict)]
    if not HAS_CLINGO:
        return AttackScenarios(
            status="skipped",
            skippedReason="clingo not installed (pip install 'audit-core[solvers]')",
            treesAnalyzed=len(trees),
            notes="attack-tree enumeration requires the clingo ASP solver")

    scenarios: list[AttackScenario] = []
    truncated: list[str] = []
    for ti, tree in enumerate(trees):
        root = tree.get("root")
        if not isinstance(root, dict):
            continue
        tid = str(tree.get("id") or f"tree-{ti}")
        facts, leaf_goal, leaf_feas, n_leaves = _flatten(root)
        if n_leaves > _MAX_LEAVES:
            truncated.append(tid)
            continue
        cut_sets = _minimal(_enumerate("\n".join(facts)))
        ranked = sorted(
            cut_sets,
            key=lambda s: (-min((leaf_feas[i] for i in s), default=1), len(s),
                           sorted(leaf_goal[i] for i in s)))
        for cut in ranked:
            plaus = min((leaf_feas[i] for i in cut), default=1)
            scenarios.append(AttackScenario(
                treeId=tid,
                rootGoal=str(root.get("goal", "")),
                leaves=sorted(leaf_goal[i] for i in cut),
                plausibility=_RANK_FEAS.get(plaus, "low"),
                size=len(cut),
            ))

    notes = (
        f"enumerated {len(scenarios)} minimal attack scenario(s) across "
        f"{len(trees)} tree(s)"
        + (f"; {len(truncated)} tree(s) skipped (> {_MAX_LEAVES} leaves)"
           if truncated else "")
        if trees else "no attack trees in the threat model")
    return AttackScenarios(
        status="run",
        solver="clingo",
        scenarios=scenarios,
        treesAnalyzed=len(trees),
        truncated=truncated,
        notes=notes,
    )
