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
from audit_core.logic.logos import LogosUnavailable
from audit_core.logic.mitigation import minimal_cut_set, paths_from_attack_tree
from audit_core.models import MitigationCutSet, MitigationFix, MitigationPathCoverage
from audit_core.phases.p0_scoping.scope_recon import (
    UPGRADE_SURFACE_DETECTED,
    UPGRADE_SURFACE_NONE_FOUND,
)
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


#: Tree ids built from THIS target's own trust boundaries. Everything else in
#: ``_PROTOCOL_TEMPLATES`` describes the protocol *class*: a stock vault or proxy
#: attack tree that is copied in whole whenever the class matches. Mirrors
#: ``attack_tree_asp._TARGET_DERIVED`` deliberately, rather than importing it, so
#: the two files can diverge if the tree builders do.
_TARGET_DERIVED_TREES = frozenset({"boundary-derived", "cross-cutting"})


def _is_target_derived_scenario(row: dict) -> bool:
    """Whether the scenario came from the target's boundaries, not a template."""
    return (str(row.get("treeId") or "") in _TARGET_DERIVED_TREES
            or str(row.get("protocolType") or "") in _TARGET_DERIVED_TREES)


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
    try:
        cut = minimal_cut_set(paths)
    except LogosUnavailable as error:
        return MitigationCutSet(
            status="skipped", skippedReason=str(error),
            notes="no minimal mitigation cut-set computed",
        )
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

    # Where the paths came from. `minimal_cut_set` is exact over the paths it is
    # handed, but "provably minimum over this protocol class's stock scenarios"
    # is not "provably minimum over this target", and the artefact said only
    # `optimal: true, method: exact`. On a clone-factory target that read as a
    # verified-optimal fix order in which five of fourteen guards hardened an
    # upgrade path the contract does not have. (#3464)
    target_paths = sum(
        1 for index, row in enumerate(rows)
        if _is_target_derived_scenario(row)
    )
    provenance = (
        "target-derived" if target_paths == len(rows)
        else "template" if target_paths == 0
        else "mixed"
    )
    method = cut.method
    optimal = cut.optimal
    if provenance == "template":
        method = f"{cut.method}-over-template-paths"
        optimal = False

    notes = (
        f"{len(fixes)} guard(s) break {severed} of {len(coverage)} enumerated "
        f"attack path(s), found by {cut.method} search"
    )
    if provenance != "target-derived":
        template_paths = len(rows) - target_paths
        notes += (
            f". {template_paths} of {len(rows)} path(s) are stock scenarios for "
            f"the protocol class rather than paths derived from this target, so "
            f"this set is minimal over the template and not over the target"
        )
        if provenance == "template":
            notes += (
                ". No path was target-derived, so optimal is reported false and "
                "the guards need gating on the target profile before they can "
                "be used as a fix order"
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
        method=method,
        optimal=optimal,
        pathProvenance=provenance,
        targetDerivedPaths=target_paths,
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


# ── the fix ORDER p9 carries (#3376, gated and joined in #3464) ────────────
#
# A template guard states a precondition the target must actually have before
# hardening it means anything. First match wins; a guard matching nothing is
# unconditional and always kept.
#
# The upgrade row deliberately keys on *upgrading*, not on *initializing*: a
# clone factory has a live initializer surface (and that is where its real bug
# was), so "Initialize implementation directly" must survive the same gate that
# drops "Storage slot collision after upgrade".
_GUARD_PRECONDITIONS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("upgrade", (
        "upgrade", "storage slot collision", "storage layout", "shifted storage",
        "shifted layout", "proxy admin", "implementation swap", "upgradeto",
        "new implementation", "diamond cut", "facet",
    )),
    ("vault", (
        "vault", "share price", "shares", "first depositor", "inflation attack",
        "donate", "totalassets", "preview vs execution", "erc4626", "erc-4626",
        "pricepershare", "redeem", "withdraw rounds",
    )),
    ("oracle", (
        "oracle", "price feed", "chainlink", "twap", "staleness", "spot price",
        "sequencer", "price manipulation",
    )),
    ("bridge", (
        "bridge", "cross-chain", "cross chain", "trusted remote", "relayer",
        "message replay", "layerzero", "canonical token",
    )),
    ("governance", (
        "governance", "proposal", "quorum", "voting", "timelock", "delegate vote",
    )),
    ("flashloan", ("flash loan", "flashloan", "flash-loan")),
    ("yield", ("unharvested", "harvest", "yield strategy", "auto-compound")),
)

#: Proxy families whose implementation address can still change after deploy.
#: ``MinimalProxy`` (EIP-1167) and ``InitializerBased`` are exactly the two that
#: cannot: a clone points at one fixed implementation for life. Lower-cased for
#: substring matching against ``scope.upgradeModel``. (#3464)
_MUTABLE_IMPL_MODELS = (
    "uups", "transparentproxy", "beacon", "diamond", "mutableimplementation",
    "erc1967storage", "namespacedstorage", "metaproxy",
)

#: ``target-profile.json`` protocol types that carry a share/asset vault surface.
_VAULT_PROTOCOL_TYPES = frozenset({
    "vault", "asset-management", "yield-aggregator", "yield-tokenization",
    "liquid-staking", "restaking", "staking", "insurance",
})

_ORACLE_DEPENDENCY_HINTS = ("chainlink", "oracle", "pyth", "tellor", "api3",
                            "redstone", "uniswap", "twap", "band")

#: Words too common to carry a join. Everything else of length > 3 counts.
_JOIN_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "when",
    "then", "than", "over", "under", "after", "before", "missing", "check",
    "checks", "issue", "issues", "contract", "contracts", "function",
    "functions", "value", "values", "attack", "exploit", "boundary",
})


def _guard_precondition(leaf: str) -> str:
    """The capability *leaf* needs the target to have, or ``""`` if it needs none."""
    low = leaf.lower()
    for capability, keywords in _GUARD_PRECONDITIONS:
        if any(k in low for k in keywords):
            return capability
    return ""


def absent_capabilities(
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
) -> frozenset[str]:
    """Capabilities the upstream profile positively establishes the target LACKS.

    Only *measured* absence counts. An artefact that never ran, or a field left
    blank, yields nothing here, so an unknown capability keeps its guards. That
    is the opposite direction of this repo's "empty is not clean" rule and the
    same principle: unmeasured is not absent. (#3464)
    """
    scope = scope if isinstance(scope, dict) else {}
    fingerprint = fingerprint if isinstance(fingerprint, dict) else {}
    profile = target_profile if isinstance(target_profile, dict) else {}
    absent: set[str] = set()

    # Upgrade — the one capability p0 measures explicitly. `upgradeSurface` says
    # whether the scan could claim anything at all; `""` there means unknown.
    surface = str(scope.get("upgradeSurface") or "").strip()
    models = " ".join(
        str(m or "") for m in (scope.get("upgradeModel"),
                               fingerprint.get("upgradeModel"))
    ).lower()
    if surface == UPGRADE_SURFACE_NONE_FOUND:
        absent.add("upgrade")
    elif surface == UPGRADE_SURFACE_DETECTED and models and not any(
        m in models for m in _MUTABLE_IMPL_MODELS
    ):
        # A clone factory: an upgrade *surface* was found, but no family in it
        # can replace the logic behind a live address.
        absent.add("upgrade")

    ptype = str(profile.get("protocolType") or "").strip().lower()
    ercs = " ".join(str(e or "") for e in (fingerprint.get("ercsDetected") or []))
    if ercs and "4626" not in ercs and ptype and ptype not in _VAULT_PROTOCOL_TYPES:
        absent.add("vault")

    deps = " ".join(
        str(d.get("name") or d.get("package") or "") if isinstance(d, dict) else str(d or "")
        for d in (fingerprint.get("dependencies") or [])
    ).lower()
    if deps and ptype and ptype != "oracle" and not any(
        h in deps for h in _ORACLE_DEPENDENCY_HINTS
    ):
        absent.add("oracle")

    return frozenset(absent)


def _tokens(text: str) -> set[str]:
    return {
        w.strip(".,:;()[]'\"`/")
        for w in text.lower().split()
        if len(w) > 3
    } - _JOIN_STOPWORDS


#: Above this share of the finding set, a word is the protocol's own vocabulary
#: rather than a description of one place. Matched on `claim_polarity`'s
#: `discriminating` and `exploit_chaining`'s `corpus_terms`: the same
#: "co-location is worth nothing when everything shares it" argument. (#3685)
_COMMON_TOKEN_SHARE = 0.30

#: Below this many findings there is no frequency to measure, so every token
#: counts as distinctive. Same floor as `corpus_terms`.
_MIN_ROWS_FOR_FREQUENCY = 4


def _common_tokens(rows: list[dict]) -> frozenset[str]:
    """The words too common across *rows* to identify a place. (#3685)"""
    if len(rows) < _MIN_ROWS_FOR_FREQUENCY:
        return frozenset()
    counts: dict[str, int] = {}
    for row in rows:
        for token in _tokens(_finding_text(row)):
            counts[token] = counts.get(token, 0) + 1
    limit = len(rows) * _COMMON_TOKEN_SHARE
    return frozenset(tok for tok, n in counts.items() if n > limit)


def _joins(
    guard_tokens: set[str], finding_tokens: set[str], common: frozenset[str]
) -> bool:
    """Whether a guard and a finding share enough to be the same place. (#3685)

    Two shared significant words AND at least one of them distinctive. The
    second clause is what the count alone cannot express: two coincidences are
    still two coincidences.
    """
    overlap = guard_tokens & finding_tokens
    return len(overlap) >= 2 and bool(overlap - common)


# ── typed-decision model: does fixing the guard close the finding? (#3782) ──
#
# The join above is two shared distinctive words, "not a verified causal
# link" (#3685). It stays the candidate generator. With the model on, every
# candidate (guard, finding) pair is asked one Noul, all of a finding's guards
# in one request over the finding record and the code at its locus. A "no"
# drops the join (recorded under the row's jev.droppedJoins), any other answer
# keeps it (jev.joins), the kept ids are ordered by probability, and a guard
# left with no join is dropped like any unjoined guard. The p2 cut set and its
# ASP enumeration are untouched: the join only exists here, where p9 has the
# findings, so this is where it is asked; row 9.14 reads the result from
# remediation.json.

_REMEDIATION = "p9_remediation/remediation.json"


def _finding_state(repo: Path, row: dict) -> dict:
    from audit_core.jev_state import function_state

    record = {k: row.get(k) for k in ("id", "title", "severity", "rootCause", "description",
                                       "impact", "category", "file", "line", "function")
              if row.get(k)}
    file = str(row.get("file") or "")
    where = row.get("function") or row.get("line")
    if file and where:
        fs = function_state(repo, file, where if isinstance(where, str) else int(where),
                            context={"finding": record})
        if "skippedReason" not in fs:
            return fs
    return {"finding": record}


def _closes_question(guard: str):
    from audit_core.jev import Noul

    return Noul(
        f"Does applying this guard close the finding (remove its root "
        f"cause, not just one symptom)? Guard: {guard}")


def _jev_refine_joins(
    kept: list[dict], rows: list[dict], unjoined: list[str],
    repo: Path, output_dir: Path | None,
    probe: list[dict] | None = None,
) -> None:
    """Check each token join with the model. In place; nothing with it off.

    *probe* (#3819) holds the gated-in guards the token overlap joined to
    nothing. Every finding is asked about every guard, kept or probed, in one
    request per finding, so a kept guard can also gain a finding it shares no
    words with. A token join survives anything but a "no" (#3782); a
    pair with no token join joins only on a "yes", which is how a guard whose
    wording shares nothing with the finding it closes is credited at all.
    """
    from audit_core import jev

    if not jev.enabled():
        return
    probe = list(probe or [])
    guards = kept + probe
    by_id = {_finding_id(r): r for r in rows if _finding_id(r)}
    questions = {f"closes:{fix['id'] or fix['guard']}": _closes_question(fix["guard"])
                 for fix in guards}
    requests = []
    order: list[str] = []
    for fid, row in by_id.items():
        requests.append((_finding_state(repo, row), questions,
                         f"{_REMEDIATION}#mitigationPriority[finding={fid}]"))
        order.append(fid)
    session = jev.Session(output_dir=output_dir, phase="p9")
    answers = dict(zip(order, session.ask_many(requests), strict=True))

    for fix in list(guards):
        name = f"closes:{fix['id'] or fix['guard']}"
        token_ids = list(fix["findingIds"])
        keep: list[tuple[float, int, str]] = []
        joins: dict[str, dict] = {}
        dropped: dict[str, dict] = {}
        for pos, fid in enumerate(token_ids):
            r = answers.get(fid)
            a = r.get(name) if r else None
            if a is None:
                keep.append((-1.0, pos, fid))
                continue
            if jev.noul_state(a) == "no":
                dropped[fid] = a.record(heuristicValue=True)
                continue
            joins[fid] = a.record(heuristicValue=True)
            keep.append((a.probability, pos, fid))
        # 9.14: a pair the token overlap missed joins on a confident "yes".
        for pos, fid in enumerate(by_id, start=len(token_ids)):
            if fid in token_ids:
                continue
            r = answers.get(fid)
            a = r.get(name) if r else None
            if a is not None and jev.noul_state(a) == "yes":
                joins[fid] = a.record(heuristicValue=False)
                keep.append((a.probability, pos, fid))
        if not joins and not dropped:
            continue
        keep.sort(key=lambda t: (-t[0], t[1]))
        fix["findingIds"] = [fid for _p, _i, fid in keep]
        fix["findingsClosed"] = len(fix["findingIds"])
        fix["jev"] = {k: v for k, v in (("joins", joins), ("droppedJoins", dropped)) if v}
        gid = str(fix.get("id") or fix.get("guard"))
        if any(fix is p for p in probe):
            if fix["findingIds"]:
                fix["joinConfidence"] = "typed-model"
                kept.append(fix)
                if gid in unjoined:
                    unjoined.remove(gid)
        elif not fix["findingIds"]:
            kept.remove(fix)
            unjoined.append(gid)


# ── typed-decision model: fix priority as a Score (#3819) ──────────────────
#
# The fix order is the cut-set rank (or severity for the findings fallback): an
# additive order over joins that are themselves a guess. With the model on,
# each entry is scored once on `jev_p9.FIX_PRIORITY` over the guard, its
# precondition and the findings it closes (severity included), and the list is
# ordered by that score for ORDER ONLY: which guards and which findings are on
# it does not change. The previous rank stays beside the score.


def _jev_priority(
    order: list[dict], rows: list[dict], repo: Path, output_dir: Path | None,
) -> bool:
    from audit_core import jev
    from audit_core.phases.p9_remediation import jev_p9

    by_id = {_finding_id(r): r for r in rows if _finding_id(r)}
    requests = []
    for entry in order:
        closes = [by_id[f] for f in entry.get("findingIds") or [] if f in by_id]
        state: dict = {
            "fix": {k: entry.get(k) for k in ("guard", "source", "pathsSevered",
                                               "topPlausibility", "soleGuardFor")
                    if entry.get(k) not in (None, "", [])},
            "findings": [jev_p9.finding_record(f) for f in closes[:8]],
        }
        if entry.get("source") == "cut-set":
            state["fix"]["precondition"] = _guard_precondition(str(entry.get("guard") or ""))
        if closes:
            first = _finding_state(repo, closes[0])
            if "function" in first:
                state["function"] = first["function"]
        requests.append((state, {"priority": jev_p9.FIX_PRIORITY},
                         f"{_REMEDIATION}#mitigationPriority[{entry.get('id')}].priority"))
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    scored = False
    for entry, r in zip(order, results, strict=True):
        a = r.get("priority")
        if a is not None:
            entry.setdefault("jev", {})["priority"] = a.record(heuristicValue=entry["rank"])
            scored = True
    if not scored:
        return False

    def key(entry: dict) -> tuple:
        rec = (entry.get("jev") or {}).get("priority")
        if isinstance(rec, dict):
            return (0, -float(rec["answer"]), entry["rank"])
        return (1, 0.0, entry["rank"])

    order.sort(key=key)
    for rank, entry in enumerate(order, start=1):
        entry["rank"] = rank
    return True


def _finding_rows(findings: object) -> list[dict]:
    """The finding dicts in a ``{"findings": [...]}`` payload or a bare list."""
    rows = findings.get("findings") if isinstance(findings, dict) else findings
    return [f for f in rows if isinstance(f, dict)] if isinstance(rows, list) else []


def _finding_id(row: dict) -> str:
    for key in ("id", "findingId", "sourceId"):
        value = str(row.get(key) or "").strip()
        if value:
            return value
    return ""


def _finding_text(row: dict) -> str:
    return " ".join(str(row.get(k) or "") for k in (
        "title", "rootCause", "description", "impact", "category",
    ))


_SEVERITY_ORDER = {
    "critical": 0, "high": 1, "medium": 2, "low": 3,
    "informational": 4, "gas": 5, "qa": 5,
}


def _severity_rank(row: dict) -> int:
    sev = str(row.get("severity") or row.get("finalSeverity") or "").strip().lower()
    return _SEVERITY_ORDER.get(sev, 6)


def _findings_derived_order(rows: list[dict]) -> list[dict]:
    """A fix order over the audit's OWN findings: severity first, and findings
    that share a root cause grouped so one fix closes the group. (#3464)"""
    groups: dict[str, list[dict]] = {}
    for row in rows:
        key = (str(row.get("rootCause") or "").strip().lower()
               or str(row.get("category") or "").strip().lower()
               or f"{row.get('file', '')}:{row.get('function', '')}".strip(":").lower()
               or _finding_id(row).lower())
        groups.setdefault(key, []).append(row)

    ordered = sorted(
        groups.items(),
        key=lambda kv: (min(_severity_rank(r) for r in kv[1]), -len(kv[1]), kv[0]),
    )
    out: list[dict] = []
    for rank, (key, members) in enumerate(ordered, start=1):
        head = min(members, key=_severity_rank)
        ids = [i for i in (_finding_id(m) for m in members) if i]
        out.append({
            "id": f"FIX-{rank:03d}",
            "rank": rank,
            "guard": str(head.get("rootCause") or head.get("title") or key),
            "findingIds": ids,
            "findingsClosed": len(members),
            "severity": str(head.get("severity")
                            or head.get("finalSeverity") or ""),
            "source": "findings",
            "pathsSevered": 0,
            "topPlausibility": "",
            "soleGuardFor": [],
        })
    return out


def remediation_priority(
    cut_set: dict | None,
    *,
    findings: object = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[list[dict], str]:
    """The ranked fix order p9 carries into ``remediation.json``, and why.

    :func:`_remediation_order` builds it; with *repo* given and the
    typed-decision model on, each entry is then scored for fix priority and
    the list ordered by that score (:func:`_jev_priority`, #3819).
    """
    order, notes = _remediation_order(
        cut_set, findings=findings, scope=scope, fingerprint=fingerprint,
        target_profile=target_profile, repo=repo, output_dir=output_dir)
    if order and repo is not None:
        from audit_core import jev

        if jev.enabled() and _jev_priority(order, _finding_rows(findings), repo, output_dir):
            notes = (f"{notes} " if notes else "") + (
                "The order is by the typed model's fix-priority score, a ranking "
                "signal; each row keeps its previous rank beside the score.")
    return order, notes


def _remediation_order(
    cut_set: dict | None,
    *,
    findings: object = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> tuple[list[dict], str]:
    """The fix order before any priority score, and why.

    With *repo* given and the typed-decision model on, each token join is
    then checked by the model, and a guard the tokens joined to nothing is
    asked too (:func:`_jev_refine_joins`, #3782, #3819).

    Returns ``(rows, notes)``.

    The original version (#3376) passed the p2 cut set straight through,
    deliberately unjoined: a cut-set entry is an attack-tree leaf and ``fixes``
    is keyed by finding id, so a join looked like a guess. On a real engagement
    that produced the whole of p9's only machine-readable fix order as fourteen
    stock guards with no ``findingId`` between them, five of which hardened an
    upgrade path an EIP-1167 clone factory does not have, while four Criticals
    appeared nowhere in it. The unjoined list was not neutral; it was the answer,
    and it was about a different protocol. (#3464)

    So the guards are now gated on the target profile, joined to the findings
    they plausibly close, and dropped when they close none. If nothing survives,
    the order falls back to the audit's own findings, severity first and grouped
    by root cause, and *says so* in the returned notes.
    """
    rows = _finding_rows(findings)
    absent = absent_capabilities(scope, fingerprint, target_profile)

    if not isinstance(cut_set, dict) or cut_set.get("status") != "run":
        if not rows:
            return [], ""
        reason = (
            "the p2 mitigation cut-set was not available, so the fix order below "
            "is derived from the audit's own findings"
        )
        return _findings_derived_order(rows), reason

    kept: list[dict] = []
    gated: list[str] = []
    unjoined: list[str] = []
    probe: list[dict] = []
    from audit_core import jev

    model_on = repo is not None and jev.enabled()
    for fix in cut_set.get("fixes") or []:
        if not isinstance(fix, dict):
            continue
        leaf = str(fix.get("leaf") or "")
        precondition = _guard_precondition(leaf)
        if precondition and precondition in absent:
            gated.append(f"{fix.get('id') or leaf} ({precondition})")
            continue
        guard_tokens = _tokens(leaf)
        # Two shared significant words, the same bar `_annotate_defenses` holds
        # a boundary defense to. One shared word joins "upgrade to malicious
        # implementation" to every finding that says "upgrade".
        #
        # ...and the same argument holds at two. `_finding_text` concatenates
        # title, description, impact and root cause, so a finding of any length
        # hits two of a six-token guard by coincidence: "Storage slot collision
        # after upgrade (shifted layout)" collected a share-flooring drain, an
        # accounting Medium and ten Lows on `storage`/`slot`/`upgrade` alone,
        # in an audit of a NON-UPGRADEABLE snapshot. Not one of the matched
        # tokens was `collision` or `shifted` -- the words carrying the guard's
        # actual meaning. So the overlap must also contain something
        # DISTINCTIVE: a word this finding set does not use everywhere. On a
        # storage-heavy protocol `storage` and `slot` self-eliminate and
        # `collision` survives. (#3685)
        common = _common_tokens(rows)
        joined = [
            _finding_id(row) for row in rows
            if _joins(guard_tokens, _tokens(_finding_text(row)), common)
            and _finding_id(row)
        ]
        entry = {
            "id": str(fix.get("id") or ""),
            "rank": int(fix.get("rank") or 0),
            "guard": leaf,
            "findingIds": joined,
            "findingsClosed": len(joined),
            "severity": "",
            "source": "cut-set",
            # The join is a keyword heuristic, not a verified closure, and
            # `findingsClosed` is a number the reader is invited to trust.
            # Saying so in the row is cheaper than being right. (#3685)
            "joinConfidence": "keyword",
            "pathsSevered": int(fix.get("pathsSevered") or 0),
            "topPlausibility": str(fix.get("topPlausibility") or ""),
            "soleGuardFor": list(fix.get("soleGuardFor") or []),
        }
        if not joined:
            unjoined.append(str(fix.get("id") or leaf))
            # A guard whose wording shares nothing with a finding may still
            # close it; with the model on it is asked rather than dropped
            # unheard. (#3819)
            if model_on:
                probe.append(entry)
            continue
        kept.append(entry)

    if (kept or probe) and repo is not None:
        _jev_refine_joins(kept, rows, unjoined, repo, output_dir, probe=probe)

    dropped_note = ""
    if gated:
        dropped_note += (
            f" {len(gated)} guard(s) were dropped because the target does not "
            f"have the surface they harden: {', '.join(sorted(gated))}."
        )
    if unjoined:
        dropped_note += (
            f" {len(unjoined)} guard(s) were dropped because they close none of "
            f"this audit's findings: {', '.join(sorted(unjoined))}."
        )

    if not kept:
        if not rows:
            return [], (
                "every cut-set guard was dropped and there is no finding set to "
                "order instead, so p9 emits no fix order." + dropped_note
            ).strip()
        reason = (
            "no cut-set guard survived gating and joining, so the fix order "
            "below is derived from the audit's own findings instead."
        ) + dropped_note
        return _findings_derived_order(rows), reason.strip()

    kept.sort(key=lambda r: (r["rank"] or 10**6, r["id"]))
    for rank, row in enumerate(kept, start=1):
        row["rank"] = rank
    # Say that `findingIds` is a guess. The notes already explain gating and
    # drops and said nothing about the join, so `findingsClosed` read as a count
    # of verified closures. (#3685)
    dropped_note += (
        " Each guard's findingIds are joined to it by shared distinctive "
        "wording, not by a verified causal link, so findingsClosed is a "
        "heuristic count: check a row before quoting it."
    )
    return kept, dropped_note.strip()
