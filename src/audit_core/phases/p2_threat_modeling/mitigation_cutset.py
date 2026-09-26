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
from audit_core.jev_questions import guard_closes_finding_request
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
    findings: object = None,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
    audit_root: Path | None = None,
) -> MitigationCutSet:
    """Compute the cut set and write ``mitigation-cutset.json``. The shell.

    With a finding set and ``TYPESAFE_API_KEY``, every (guard, finding) pair
    the token join proposes is asked "does fixing this guard close this
    finding?" once, here, and recorded as ``guardJoins`` for p9 to read.
    (#3782)
    """
    _log("computing the minimal mitigation cut-set over the enumerated attack paths")
    result = build_cut_set(attack_scenarios)
    if result.status == "run" and _finding_rows(findings):
        result.guardJoins = ask_guard_joins(
            audit_root if audit_root is not None else
            (output_dir.parent if output_dir is not None else None),
            result.to_dict(), findings, scope=scope, fingerprint=fingerprint,
            target_profile=target_profile)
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


# ── 2.12 / 9.14: does fixing guard G close finding F? (#3782) ───────────────

#: P(closes) a join must clear to be kept. Provisional default until measured
#: on bugbench (docs/jev-integration.md §2.7).
GUARD_CLOSES_THRESHOLD = 0.5


def candidate_joins(
    cut_set: dict | None,
    findings: object,
    *,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
) -> list[tuple[dict, dict]]:
    """``(fix, finding)`` pairs the token join proposes, gated fixes excluded. Pure.

    The token join stays the candidate generator; only the model decides which
    of its candidates is a real closure.
    """
    rows = _finding_rows(findings)
    if not isinstance(cut_set, dict) or not rows:
        return []
    absent = absent_capabilities(scope, fingerprint, target_profile)
    common = _common_tokens(rows)
    out: list[tuple[dict, dict]] = []
    for fix in cut_set.get("fixes") or []:
        if not isinstance(fix, dict):
            continue
        leaf = str(fix.get("leaf") or "")
        precondition = _guard_precondition(leaf)
        if precondition and precondition in absent:
            continue
        guard_tokens = _tokens(leaf)
        for row in rows:
            if _finding_id(row) and _joins(guard_tokens, _tokens(_finding_text(row)), common):
                out.append((fix, row))
    return out


def _guard_record(fix: dict) -> dict:
    return {"id": str(fix.get("id") or ""), "guard": str(fix.get("leaf") or "")}


def ask_guard_joins(
    audit_root: Path | None,
    cut_set: dict | None,
    findings: object,
    *,
    scope: dict | None = None,
    fingerprint: dict | None = None,
    target_profile: dict | None = None,
) -> list[dict]:
    """Ask the shared 2.12 / 9.14 question over every candidate pair. The shell.

    The request comes from ``jev_questions.guard_closes_finding_request``, so
    p9 asking the same pair reads this decision from the cache. Returns
    ``[]`` with no key.
    """
    from audit_core import jev

    pairs = candidate_joins(cut_set, findings, scope=scope, fingerprint=fingerprint,
                            target_profile=target_profile)
    if not pairs:
        return []
    with jev.session(audit_root, phase="p2") as js:
        if not js.enabled:
            return []
        results = js.ask_many(
            [guard_closes_finding_request(_guard_record(fix), row) for fix, row in pairs],
            consumers=[f"p2_threat_modeling/mitigation-cutset.json#guardJoins"
                       f"[{fix.get('id')}:{_finding_id(row)}]" for fix, row in pairs],
        )
    out: list[dict] = []
    for (fix, row), res in zip(pairs, results, strict=True):
        ans = res.get("closes")
        if ans is None:
            continue
        out.append({
            "fixId": str(fix.get("id") or ""),
            "guard": str(fix.get("leaf") or ""),
            "findingId": _finding_id(row),
            "closes": ans.holds(GUARD_CLOSES_THRESHOLD),
            "heuristicValue": True,
            **ans.provenance(),
        })
    return out


def _model_joins(cut_set: dict, fix: dict) -> list[dict] | None:
    """This fix's recorded model joins, or ``None`` when it has none."""
    fid = str(fix.get("id") or "")
    rows = [j for j in cut_set.get("guardJoins") or []
            if isinstance(j, dict) and str(j.get("fixId") or "") == fid]
    return rows or None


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
) -> tuple[list[dict], str]:
    """The ranked fix order p9 carries into ``remediation.json``, and why.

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
        # 2.12 / 9.14: when p2 recorded the model's answer for this guard's
        # candidate pairs, the answer decides which joins are closures and the
        # token join is kept as heuristicValue. (#3782)
        model = _model_joins(cut_set, fix)
        jev_stamp: dict = {}
        if model is not None:
            heuristic = joined
            closes = {str(j.get("findingId")): j for j in model if j.get("closes")}
            joined = [fid for fid in heuristic if fid in closes]
            jev_stamp = {"findingIds": {
                "heuristicValue": heuristic,
                "joins": [{k: closes[fid][k] for k in ("findingId", "jevDecisionId",
                                                      "jevProbability") if k in closes[fid]}
                          for fid in joined]}}
        if not joined:
            unjoined.append(str(fix.get("id") or leaf))
            continue
        kept.append({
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
            "joinConfidence": "model" if jev_stamp else "keyword",
            "pathsSevered": int(fix.get("pathsSevered") or 0),
            "topPlausibility": str(fix.get("topPlausibility") or ""),
            "soleGuardFor": list(fix.get("soleGuardFor") or []),
        })
        if jev_stamp:
            kept[-1]["jev"] = jev_stamp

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
