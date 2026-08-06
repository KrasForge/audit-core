"""Phase 2.12 — the minimal mitigation cut-set over the enumerated attack paths.

``attack_tree_asp`` (#2013) answers "which minimal sets of leaf preconditions
achieve the attacker's goal". Its dual — "what is the **smallest** set of guards
that breaks **every** one of those paths" — was written as a solver in
``logic/mitigation.py`` (#2090) and then imported by nothing: p2 built the tree,
p9 fixed findings one at a time, and the fix-prioritisation question had nowhere
to run. This is the orchestrator that gives it one. (#3376)

Functional core / imperative shell: :func:`build_cut_set` is pure (dicts in,
value object out) and :func:`run_mitigation_cutset` is the only function that
touches the filesystem.

**There is no optional solver here.** ``logic/mitigation`` is exact for the small
candidate sets a real attack tree produces and greedy beyond its own limit, both
in pure Python, so this tool never degrades on a missing binary. What it *does*
degrade on is an absent or empty enumeration upstream: with no path to cut it
records ``status="skipped"`` and why, so "no attack path was analysed" can never
be read as "no fix is needed".
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.logic.mitigation import minimal_cut_set, paths_from_attack_tree
from audit_core.models import MitigationCutSet, MitigationFix, MitigationPathCoverage
from audit_core.runner import log

PHASE = "2.12"

#: Ranking order for a severed path's plausibility. A guard that closes an easy
#: attack is worth more than one that closes only a hard one.
_PLAUSIBILITY_RANK = {"high": 3, "medium": 2, "low": 1}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _scenario_rows(scenarios: object) -> list[dict]:
    """The well-formed scenario dicts in an ``attack-scenarios.json`` payload."""
    if not isinstance(scenarios, list):
        return []
    return [s for s in scenarios if isinstance(s, dict)]


def _scenario_id(row: dict, index: int) -> str:
    """The row's own id, or a positional fallback for an artefact written before
    ``AttackScenario.id`` existed.

    The fallback mirrors the enumerator's own numbering, so an older artefact
    still joins rather than producing blank references. (#3376)
    """
    sid = str(row.get("id") or "").strip()
    return sid or f"SCN-{index + 1:03d}"


def build_cut_set(attack_scenarios: dict | None) -> MitigationCutSet:
    """The whole ``mitigation-cutset.json`` payload. Pure.

    *attack_scenarios* is an ``attack-scenarios.json`` payload. An upstream run
    that was itself skipped (clingo absent) is reported as skipped here too and
    names the upstream reason, because a cut set over zero paths is not a result.
    """
    payload = attack_scenarios or {}
    rows = _scenario_rows(payload.get("scenarios"))
    upstream_status = str(payload.get("status") or "").strip()

    if not rows:
        if not payload:
            reason = (
                "attack-scenarios.json is absent. Run attack-scenarios first; "
                "the cut set is computed over the paths it enumerates"
            )
        elif upstream_status == "skipped":
            reason = (
                "the attack-path enumeration was skipped upstream, so there is "
                "no path to cut. Upstream reason: "
                + (str(payload.get("skippedReason") or "").strip() or "not recorded")
            )
        else:
            reason = (
                "the attack-path enumeration ran and produced no path, so there "
                "is nothing to cut. This is a property of the attack trees, not "
                "of the fix set"
            )
        return MitigationCutSet(
            status="skipped", skippedReason=reason,
            notes="no minimal mitigation cut-set computed",
        )

    paths = paths_from_attack_tree(rows, leaf_key="leaves")
    cut = minimal_cut_set(paths)
    chosen = sorted(cut.mitigations)

    # Pass 1: which chosen guards each path meets, and the roll-up per guard.
    hits_per_path: list[list[str]] = []
    severed_by_leaf: dict[str, list[str]] = {leaf: [] for leaf in chosen}
    tree_by_leaf: dict[str, set[str]] = {leaf: set() for leaf in chosen}
    plausibility_by_leaf: dict[str, int] = dict.fromkeys(chosen, 0)
    sole_by_leaf: dict[str, list[str]] = {leaf: [] for leaf in chosen}

    for index, (row, leaves) in enumerate(zip(rows, paths, strict=True)):
        sid = _scenario_id(row, index)
        tree_id = str(row.get("treeId") or "")
        plausibility = str(row.get("plausibility") or "").lower()
        hits = sorted(leaves & cut.mitigations)
        hits_per_path.append(hits)
        for leaf in hits:
            severed_by_leaf[leaf].append(sid)
            if tree_id:
                tree_by_leaf[leaf].add(tree_id)
            plausibility_by_leaf[leaf] = max(
                plausibility_by_leaf[leaf],
                _PLAUSIBILITY_RANK.get(plausibility, 0),
            )
        if len(hits) == 1:
            sole_by_leaf[hits[0]].append(sid)

    # Pass 2: rank the guards, then number them, so FIX-001 IS the top-ranked
    # guard. Numbering in leaf order and ranking separately gave two orderings
    # over the same list, which is how a reader ends up fixing FIX-001 first and
    # closing the fewest paths.
    #
    # The acceptance criterion in the issue: a guard that breaks several paths
    # must outrank one that breaks a single leaf. Plausibility breaks the tie
    # (close the easy attack first), then the leaf name so the order is stable.
    ordered = sorted(chosen, key=lambda leaf: (
        -len(severed_by_leaf[leaf]),
        -plausibility_by_leaf[leaf],
        leaf,
    ))
    fix_id = {leaf: f"FIX-{i + 1:03d}" for i, leaf in enumerate(ordered)}
    cuttable_total = sum(1 for leaves in paths if leaves)
    rank_name = {v: k for k, v in _PLAUSIBILITY_RANK.items()}
    fixes = [
        MitigationFix(
            id=fix_id[leaf],
            leaf=leaf,
            rank=rank,
            pathsSevered=len(severed_by_leaf[leaf]),
            coverage=(
                round(len(severed_by_leaf[leaf]) / cuttable_total, 4)
                if cuttable_total else 0.0
            ),
            scenarioIds=severed_by_leaf[leaf],
            treeIds=sorted(tree_by_leaf[leaf]),
            topPlausibility=rank_name.get(plausibility_by_leaf[leaf], ""),
            soleGuardFor=sole_by_leaf[leaf],
        )
        for rank, leaf in enumerate(ordered, start=1)
    ]

    # Pass 3: the per-path view, now that every guard has its id.
    coverage = [
        MitigationPathCoverage(
            scenarioId=_scenario_id(row, index),
            treeId=str(row.get("treeId") or ""),
            rootGoal=str(row.get("rootGoal") or ""),
            plausibility=str(row.get("plausibility") or ""),
            leafCount=len(leaves),
            severedBy=[fix_id[leaf] for leaf in hits],
            cuttable=bool(leaves),
        )
        for index, (row, leaves, hits)
        in enumerate(zip(rows, paths, hits_per_path, strict=True))
    ]

    uncuttable = len(coverage) - cuttable_total
    severed = sum(1 for c in coverage if c.severedBy)
    notes = (
        f"{len(fixes)} guard(s) break {severed} of {len(coverage)} enumerated "
        f"attack path(s), found by {cut.method} search"
    )
    if uncuttable:
        notes += (
            f". {uncuttable} path(s) carry no leaf precondition, so they are "
            f"unconditionally reachable and no guard over the leaves cuts them"
        )
    if not cut.optimal:
        notes += (
            ". The candidate set was past the exact-search limit, so this is a "
            "greedy approximation: it breaks every cuttable path but may not be "
            "the smallest set that does"
        )

    return MitigationCutSet(
        status="run",
        method=cut.method,
        optimal=cut.optimal,
        cutSetSize=len(fixes),
        pathsAnalyzed=len(coverage),
        pathsSevered=severed,
        pathsUncuttable=uncuttable,
        fixes=fixes,
        pathCoverage=coverage,
        notes=notes,
    )


def run_mitigation_cutset(
    attack_scenarios: dict | None = None,
    *,
    output_dir: Path | None = None,
) -> MitigationCutSet:
    """Compute the cut set and write ``mitigation-cutset.json``. The shell."""
    _log("computing the minimal mitigation cut-set over the enumerated attack paths")
    result = build_cut_set(attack_scenarios)
    if result.status == "skipped":
        _log(f"skipped: {result.skippedReason}")
    else:
        _log(
            f"{result.cutSetSize} guard(s) break {result.pathsSevered} of "
            f"{result.pathsAnalyzed} path(s) ({result.method})"
        )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "mitigation-cutset.json",
            json.dumps(result.to_dict(), indent=2) + "\n",
        )
    return result


def report_section(cut_set: dict | None) -> dict:
    """The ``these N guards break M paths`` block p8 folds into ``report.json``.

    p8 already folds two upstream artefacts this way (``chainedExploits`` from
    p6.7, ``tokenCompatibility`` from p1); this is the third. An absent, skipped
    or empty payload degrades to ``{}`` so the report section renders only on
    real signal, which is the same contract ``build_token_compatibility`` keeps.
    (#3376)
    """
    if not isinstance(cut_set, dict):
        return {}
    fixes = cut_set.get("fixes")
    if cut_set.get("status") != "run" or not isinstance(fixes, list) or not fixes:
        return {}
    kept = [f for f in fixes if isinstance(f, dict)]
    if not kept:
        return {}
    return {
        "cutSetSize": cut_set.get("cutSetSize", len(kept)),
        "pathsAnalyzed": cut_set.get("pathsAnalyzed", 0),
        "pathsSevered": cut_set.get("pathsSevered", 0),
        "pathsUncuttable": cut_set.get("pathsUncuttable", 0),
        "optimal": bool(cut_set.get("optimal")),
        "method": str(cut_set.get("method") or ""),
        "fixes": kept,
        "summary": (
            f"{len(kept)} guard(s) break {cut_set.get('pathsSevered', 0)} of "
            f"{cut_set.get('pathsAnalyzed', 0)} enumerated attack path(s)"
        ),
    }


def remediation_priority(cut_set: dict | None) -> list[dict]:
    """The ranked guard list p9 carries into ``remediation.json``. (#3376)

    Deliberately NOT joined to the finding-keyed fix set: a cut-set entry is a
    leaf precondition of an attack tree, not a finding id, and inventing a join
    between the two id-spaces is exactly the kind of guess that produced a 0%
    hit-rate join elsewhere in this pipeline. It travels as its own ordered list
    so the operator fixing things has the highest-coverage guard first.
    """
    if not isinstance(cut_set, dict) or cut_set.get("status") != "run":
        return []
    out: list[dict] = []
    for fix in cut_set.get("fixes") or []:
        if not isinstance(fix, dict):
            continue
        out.append({
            "id": str(fix.get("id") or ""),
            "rank": int(fix.get("rank") or 0),
            "guard": str(fix.get("leaf") or ""),
            "pathsSevered": int(fix.get("pathsSevered") or 0),
            "topPlausibility": str(fix.get("topPlausibility") or ""),
            "soleGuardFor": list(fix.get("soleGuardFor") or []),
        })
    return out
