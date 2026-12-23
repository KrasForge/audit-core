"""Phase 2 — attack-tree leaf enumeration via clingo ASP (#2013).

An attack tree (``AttackTree`` in threat-model.json) is an AND/OR decomposition of
an attacker goal into sub-goals and leaf preconditions. "Which minimal sets of
leaves achieve the root?" is an enumeration/search problem — the tree's *cut
sets*, each a concrete attack scenario — which ASP expresses naturally. This
flattens each tree into ``logic/asp/attack_tree.lp`` facts, enumerates the
satisfying leaf-sets with clingo, keeps the subset-minimal ones, and ranks them by
plausibility (weakest leaf's feasibility) then size.

A **new capability, not a Datalog backend** (see ``openwiki/architecture/logic-layer.md``): gated behind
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


#: Tree ids/types built from the target's own boundaries rather than a template.
_TARGET_DERIVED = frozenset({"boundary-derived", "cross-cutting"})


def _is_target_derived(tree: dict) -> bool:
    """Whether *tree* was built from this target, not from a protocol template.

    A scenario enumerated from a template describes the protocol *class*; one
    enumerated from the boundary tree describes THIS contract. Reporting them
    without distinction let five flash-loan-governance scenarios stand as the
    analysis of a Cosmos bridge. (#3313)
    """
    return (str(tree.get("id") or "") in _TARGET_DERIVED
            or str(tree.get("protocolType") or "") in _TARGET_DERIVED)


def _leaf_count(node: dict) -> int:
    """Achievable leaves under *node*, matching :func:`_flatten`'s accounting."""
    if bool(node.get("mitigated")) or str(node.get("type", "")).upper() == "DEFENSE":
        return 0
    children = [c for c in (node.get("children") or []) if isinstance(c, dict)]
    if str(node.get("type", "OR")).upper() == "LEAF" or not children:
        return 1
    return sum(_leaf_count(c) for c in children)


def _tractable_subtrees(root: dict) -> tuple[list[dict], int]:
    """Split *root* into subtrees within the leaf cap. ``(subtrees, unsplittable)``.

    The cap exists because the solver enumerates every satisfying set, which is
    exponential in the leaf count. Dropping the whole tree at the boundary threw
    away the only tree derived from the target under review while keeping a
    generic template's results — the enumeration then described a protocol the
    target is not.

    An OR root is a disjunction: each branch is an independent way to reach the
    goal, so enumerating the branches separately yields exactly the same cut sets
    as enumerating the whole. That turns one intractable tree into several
    tractable ones. An AND node cannot be split this way (its cut sets span the
    branches), so an oversized AND subtree is reported as unsplittable rather
    than silently dropped. (#3313)
    """
    if _leaf_count(root) <= _MAX_LEAVES:
        return [root], 0
    if str(root.get("type", "OR")).upper() != "OR":
        return [], 1
    out: list[dict] = []
    unsplittable = 0
    for child in (root.get("children") or []):
        if not isinstance(child, dict):
            continue
        sub, bad = _tractable_subtrees(child)
        out.extend(sub)
        unsplittable += bad
    return out, unsplittable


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
    # Analyse the trees derived from THIS target before any generic template, so
    # that if a budget is ever exhausted the survivors are the relevant ones.
    ordered = sorted(
        enumerate(trees), key=lambda it: not _is_target_derived(it[1]))
    for ti, tree in ordered:
        root = tree.get("root")
        if not isinstance(root, dict):
            continue
        tid = str(tree.get("id") or f"tree-{ti}")
        origin = "target" if _is_target_derived(tree) else "template"
        subtrees, unsplittable = _tractable_subtrees(root)
        if unsplittable:
            truncated.append(tid)
        for sub in subtrees:
            facts, leaf_goal, leaf_feas, _n = _flatten(sub)
            cut_sets = _minimal(_enumerate("\n".join(facts)))
            ranked = sorted(
                cut_sets,
                key=lambda s: (-min((leaf_feas[i] for i in s), default=1), len(s),
                               sorted(leaf_goal[i] for i in s)))
            for cut in ranked:
                plaus = min((leaf_feas[i] for i in cut), default=1)
                scenarios.append(AttackScenario(
                    # Numbered in emission order so the handle is stable for a
                    # given tree set. Consumers had to invent their own key
                    # without it, and two of them invented the same one. (#3376)
                    id=f"SCN-{len(scenarios) + 1:03d}",
                    treeId=tid,
                    # The whole tree's goal, not the branch's: a scenario reached
                    # through one disjunct still achieves the root objective.
                    rootGoal=str(root.get("goal", "")),
                    leaves=sorted(leaf_goal[i] for i in cut),
                    plausibility=_RANK_FEAS.get(plaus, "low"),
                    size=len(cut),
                    derivedFrom=origin,
                ))

    from_target = sum(1 for s in scenarios if s.derivedFrom == "target")
    notes = (
        f"enumerated {len(scenarios)} minimal attack scenario(s) across "
        f"{len(trees)} tree(s); {from_target} derived from this target and "
        f"{len(scenarios) - from_target} from a protocol template"
        + (f"; {len(truncated)} tree(s) partly skipped (an AND subtree over "
           f"{_MAX_LEAVES} leaves cannot be decomposed)" if truncated else "")
        if trees else "no attack trees in the threat model")
    # A run whose scenarios are ALL from templates has described the protocol
    # class, not this contract. That is the shape that produced flash-loan
    # governance attacks for a bridge, so say it rather than leaving the reader
    # to notice. (#3313)
    if scenarios and not from_target:
        notes += (
            ". WARNING: every scenario comes from a protocol template, so none "
            "of them is evidence about this target's own boundaries"
        )
    return AttackScenarios(
        status="run",
        solver="clingo",
        scenarios=scenarios,
        treesAnalyzed=len(trees),
        truncated=truncated,
        notes=notes,
    )
