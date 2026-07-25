"""
Phase 0M — Multi-target / monorepo & multi-chain engagement scoping (#1303)

Real engagements often cover a monorepo of protocols, or the same protocol
deployed across several chains. The rest of the pipeline reasons about a single
``scope.json``; this module folds several per-target scopes into one
``targets.json`` engagement artefact with an explicit cross-target / cross-chain
roll-up.

Given a list of per-target ``scope.json`` dicts (each a ``ScopeArtefact``
shape), :func:`build_targets` produces:

  * a normalised ``EngagementTarget`` per input (id/commit/chain/scope);
  * ``crossTarget`` — the shared/divergent view:
      - ``sharedChains``: chains covered by more than one target,
      - ``divergentDeployments``: a chain reached by >1 target, flagged when the
        declared addresses differ (the "same protocol, divergent deployment"
        surface that cross-chain analysis needs a home for),
      - ``sharedDependencyDrift``: a dependency pinned to *different* versions
        across targets (supply-chain drift within one engagement),
      - ``bridgeAssumptions``: cross-chain / bridge notes carried up from any
        target's ``assumptions``;
  * ``rollup`` — engagement-wide target/chain/framework counts.

Pure and offline: no network, no filesystem — deterministic from its inputs.
"""

from __future__ import annotations

import re

from audit_core.models import (
    ChainEntry,
    CrossTargetAnalysis,
    DivergentDeployment,
    EngagementMeta,
    EngagementTarget,
    ScopeDependency,
    SharedDependencyDrift,
    TargetsArtefact,
    TargetsRollup,
)

PHASE = "0M"

# Assumptions mentioning any of these read as cross-chain / bridge trust
# assumptions and are surfaced under crossTarget.bridgeAssumptions.
#
# `canonical` used to be a bare keyword, which fired on unrelated prose ("the
# canonical ordering of settlement events") — a false cross-chain signal costs
# an auditor as much as a missed one, so it now needs a cross-domain noun after
# it. `sequencer` was added because an L2 liveness/censorship assumption is
# exactly the cross-domain trust this list exists to surface. (#3049)
_BRIDGE_RE = re.compile(
    r"\b(?:bridge|cross[\s-]?chain|messaging|relayer|sequencer|layerzero|"
    r"wormhole|ccip|axelar|hyperlane|l1|l2|rollup)\b"
    r"|\bcanonical[\s-]+(?:bridge|token|chain|message|messenger|deployment)\b",
    re.IGNORECASE,
)

# scope.json assumptions routinely name contracts in CamelCase ("the
# L1StandardBridge is trusted"), where the \b anchors above never fire — an
# assumption that literally says "Bridge" was being dropped. Splitting on the
# lower/digit→upper boundary before matching makes those hits visible without
# loosening the word boundaries for ordinary prose. (#3049)
_CAMEL_SPLIT_RE = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")

_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _slug(text: str) -> str:
    """Best-effort stable slug from a repo/name string."""
    base = text.rsplit("/", 1)[-1]
    base = base.removesuffix(".git")
    return _SLUG_RE.sub("-", base.lower()).strip("-")


def _repo_label(repository: str) -> str:
    """Human label for a repository URL — the bare repo name ("acme/core.git" →
    "core"), the one part of a scope that differs per target."""
    return repository.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")


def _as_list(value: object) -> list:
    """Container fields degrade to empty rather than raising.

    ``chains`` / ``dependencies`` / ``inScope`` / ``assumptions`` used to be
    iterated behind a bare ``or []``, which only covers ``null`` — a scalar
    (``"chains": 1``) raised ``TypeError`` mid-build and wrote no artefact, and
    a string would have been iterated character by character. A well-formed but
    stringly-typed scope.json must not crash harder than a malformed one, the
    same contract the non-dict ``target``/``engagement``/``addresses`` guards
    already keep. (#2832)
    """
    return list(value) if isinstance(value, (list, tuple)) else []


def _coerce_chain_id(value: object) -> int:
    """Best-effort integer chainId.

    Accepts ints and decimal/hex strings (``"1"``, ``"0x1"``); anything
    non-numeric — a named chain (``"mainnet"``), a list/dict, ``None`` — degrades
    to ``0`` instead of raising, mirroring how ``_load_json`` tolerates corrupt
    input. A well-formed but stringly-typed ``scope.json`` must not crash harder
    than a malformed one.
    """
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)):
        try:
            return int(value)
        except (ValueError, OverflowError):  # NaN / inf
            return 0
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return 0
        base = 16 if s.lower().lstrip("+-").startswith("0x") else 10
        try:
            return int(s, base)
        except ValueError:
            return 0
    return 0


def _chain_entries(scope: dict) -> list[ChainEntry]:
    out: list[ChainEntry] = []
    for c in _as_list(scope.get("chains")):
        if not isinstance(c, dict):
            continue
        name = str(c.get("name", "") or "")
        chain_id = _coerce_chain_id(c.get("chainId", 0))
        if not name and not chain_id:
            continue
        raw_addresses = c.get("addresses", {})
        addresses = dict(raw_addresses) if isinstance(raw_addresses, dict) else {}
        out.append(ChainEntry(
            name=name,
            chainId=chain_id,
            addresses=addresses,
        ))
    return out


def _dependencies(scope: dict) -> list[ScopeDependency]:
    out: list[ScopeDependency] = []
    for d in _as_list(scope.get("dependencies")):
        if not isinstance(d, dict):
            continue
        name = str(d.get("name", "") or "")
        if not name:
            continue
        out.append(ScopeDependency(
            name=name,
            version=str(d.get("version", "") or ""),
            type=str(d.get("type", "") or ""),
        ))
    return out


def _to_target(scope: dict, index: int) -> EngagementTarget:
    target = scope.get("target")
    if not isinstance(target, dict):
        target = {}
    repository = str(target.get("repository", "") or "")
    engagement = scope.get("engagement")
    if not isinstance(engagement, dict):
        engagement = {}
    # The per-target identifier wins over engagement.client: a ScopeArtefact has
    # no top-level `name`, so preferring the client gave every target in the
    # engagement the identical label ("Acme", "Acme", …) — zero information in
    # the one column that exists to tell targets apart. Client stays only as a
    # last resort before the positional default. (#3052)
    name = str(
        scope.get("name")
        or _repo_label(repository)
        or engagement.get("client")
        or f"target-{index + 1}"
    )
    tid = _slug(str(scope.get("id") or repository or name)) or f"target-{index + 1}"
    return EngagementTarget(
        id=tid,
        name=name,
        repository=repository,
        commit=str(target.get("commit", "") or ""),
        branch=str(target.get("branch", "") or ""),
        framework=str(target.get("framework", "") or ""),
        inScope=[str(p) for p in _as_list(scope.get("inScope"))],
        chains=_chain_entries(scope),
        dependencies=_dependencies(scope),
    )


def _dedupe_ids(targets: list[EngagementTarget]) -> None:
    """Ensure target ids are unique in-place (suffix collisions with -2, -3…).

    The suffixed candidate is re-checked against every id already taken, so a
    generated ``-2`` that collides with a pre-existing base (ids
    ``["core", "core", "core-2"]``) is bumped again rather than silently
    duplicated — preserving the "unique within the engagement" invariant that
    the cross-target roll-up keys on.
    """
    seen: set[str] = set()
    for t in targets:
        base = t.id
        candidate = base
        n = 1
        while candidate in seen:
            n += 1
            candidate = f"{base}-{n}"
        t.id = candidate
        seen.add(candidate)


def _chain_name_to_id(targets: list[EngagementTarget]) -> dict[str, int]:
    """Map each chain *name* to the first non-zero chainId declared for it, so a
    chain named-but-unpinned in one target can borrow the id another target gave
    the same name."""
    name_to_id: dict[str, int] = {}
    for t in targets:
        for c in t.chains:
            if c.name and c.chainId and c.name not in name_to_id:
                name_to_id[c.name] = c.chainId
    return name_to_id


def _chain_key(name: str, chain_id: int, name_to_id: dict[str, int]) -> tuple[str, object] | None:
    """Canonical identity for a chain occurrence.

    chainId is authoritative, so it is the primary key (a chain named by one
    target and left unnamed by another — same physical chainId — still merges);
    a name with no chainId anywhere falls back to a name key.
    """
    cid = chain_id or name_to_id.get(name, 0)
    if cid:
        return ("id", cid)
    if name:
        return ("name", name)
    return None


def _chain_groups(targets: list[EngagementTarget]) -> list[dict]:
    """Merge chain occurrences across targets by physical identity (chainId
    first, name fallback). Returns groups in first-appearance order, each with a
    stable display name, canonical chainId, and per-target address sets."""
    name_to_id = _chain_name_to_id(targets)
    order: list[tuple] = []
    per_target: dict[tuple, dict[str, frozenset[tuple[str, str]]]] = {}
    names: dict[tuple, set[str]] = {}
    ids: dict[tuple, int] = {}
    for t in targets:
        for c in t.chains:
            key = _chain_key(c.name, c.chainId, name_to_id)
            if key is None:
                continue
            if key not in per_target:
                per_target[key] = {}
                order.append(key)
            addrs = frozenset(
                (role, str(a).lower()) for role, a in _flatten_addresses(c.addresses)
            )
            prev = per_target[key].get(t.id)
            per_target[key][t.id] = (prev | addrs) if prev is not None else addrs
            if c.name:
                names.setdefault(key, set()).add(c.name)
            cid = c.chainId or name_to_id.get(c.name, 0)
            if cid and key not in ids:
                ids[key] = cid

    groups: list[dict] = []
    for key in order:
        group_names = names.get(key)
        display = sorted(group_names)[0] if group_names else str(key[1])
        groups.append({
            "display": display,
            "chainId": ids.get(key, 0),
            "perTarget": per_target[key],
        })
    _disambiguate_displays(groups)
    return groups


def _disambiguate_displays(groups: list[dict]) -> None:
    """Make each group's display name unique in-place by folding in the chainId.

    Two physically distinct chains can carry the same name (two "l2"s, ids 10
    and 8453). They are correctly separate groups, but both rendered as a bare
    ``l2``, so rollup.chains and crossTarget.sharedChains listed the same label
    twice with nothing to tell them apart — and any consumer taking ``set()``
    over them disagreed with chainCount. Only the colliding names are qualified,
    so the ordinary one-chain-per-name case keeps its plain label. (#3047)
    """
    counts: dict[str, int] = {}
    for g in groups:
        counts[g["display"]] = counts.get(g["display"], 0) + 1
    seen: set[str] = set()
    for g in groups:
        base = g["display"]
        if counts[base] > 1 and g["chainId"]:
            base = f"{base} ({g['chainId']})"
        candidate = base
        n = 1
        while candidate in seen:
            n += 1
            candidate = f"{base}-{n}"
        seen.add(candidate)
        g["display"] = candidate


def _cross_target(targets: list[EngagementTarget], scopes: list[dict]) -> CrossTargetAnalysis:
    shared_chains: list[str] = []
    divergent: list[DivergentDeployment] = []
    for group in sorted(_chain_groups(targets), key=lambda g: (g["display"], g["chainId"])):
        per_target = group["perTarget"]
        if len(per_target) < 2:
            continue
        shared_chains.append(group["display"])
        addr_sets = [a for a in per_target.values() if a]
        divergent_addresses = len({tuple(sorted(a)) for a in addr_sets}) > 1
        note = (
            "Same chain reached by multiple targets with differing declared "
            "addresses — verify these are distinct deployments, not a scope gap."
            if divergent_addresses else
            "Same chain reached by multiple targets."
        )
        divergent.append(DivergentDeployment(
            chain=group["display"],
            chainId=group["chainId"],
            targets=sorted(per_target),
            divergentAddresses=divergent_addresses,
            note=note,
        ))

    drift = _dependency_drift(targets)
    bridge = _bridge_assumptions(scopes)
    return CrossTargetAnalysis(
        sharedChains=shared_chains,
        divergentDeployments=divergent,
        sharedDependencyDrift=drift,
        bridgeAssumptions=bridge,
        notes="",
    )


def _flatten_addresses(addresses: dict, prefix: str = "") -> list[tuple[str, str]]:
    """Collect ``(role, address)`` leaf pairs from a scope chain ``addresses`` map.

    The role key is carried (dotted for nested maps) because the divergence
    comparison is per role: two targets that declare the same addresses under
    swapped roles — A's ``vault`` is B's ``router`` — are pointing at different
    contracts and must read as divergent. Dropping the keys made that case look
    identical. A list under one role keeps that role for every element, so a
    reordered list is not mistaken for a divergence. (#3043)
    """
    out: list[tuple[str, str]] = []
    for k, v in (addresses or {}).items():
        role = f"{prefix}{k}"
        if isinstance(v, str):
            out.append((role, v))
        elif isinstance(v, list):
            out.extend((role, str(x)) for x in v if isinstance(x, str))
        elif isinstance(v, dict):
            out.extend(_flatten_addresses(v, f"{role}."))
    return out


def _dependency_drift(targets: list[EngagementTarget]) -> list[SharedDependencyDrift]:
    # dep name -> {version: [target_ids]} and dep type
    acc: dict[str, dict[str, list[str]]] = {}
    types: dict[str, str] = {}
    for t in targets:
        for d in t.dependencies:
            versions = acc.setdefault(d.name, {})
            versions.setdefault(d.version, []).append(t.id)
            if d.type and d.name not in types:
                types[d.name] = d.type

    out: list[SharedDependencyDrift] = []
    for name, versions in sorted(acc.items()):
        target_ids = sorted({tid for ids in versions.values() for tid in ids})
        if len(target_ids) < 2:
            continue
        distinct = sorted(v for v in versions if v)
        out.append(SharedDependencyDrift(
            name=name,
            type=types.get(name, ""),
            versions=distinct,
            targets=target_ids,
            drift=len(distinct) > 1,
        ))
    return out


def _is_bridge_assumption(text: str) -> bool:
    """True when an assumption reads as a cross-chain / bridge trust assumption.

    Matched against a CamelCase-split copy of the text so contract names carry
    their keyword ("L1StandardBridge" → "L1 Standard Bridge"). (#3049)
    """
    return bool(_BRIDGE_RE.search(_CAMEL_SPLIT_RE.sub(" ", text)))


def _bridge_assumptions(scopes: list[dict]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for scope in scopes:
        for a in _as_list(scope.get("assumptions")):
            text = str(a).strip()
            if text and _is_bridge_assumption(text) and text not in seen:
                seen.add(text)
                out.append(text)
    return out


def _rollup(targets: list[EngagementTarget]) -> TargetsRollup:
    # Merge chains by physical identity (chainId first) so a chain named by one
    # target and left unnamed by another is not double-counted.
    chains = [g["display"] for g in _chain_groups(targets)]
    frameworks: list[str] = []
    for t in targets:
        if t.framework and t.framework not in frameworks:
            frameworks.append(t.framework)
    return TargetsRollup(
        targetCount=len(targets),
        chainCount=len(chains),
        chains=chains,
        frameworks=frameworks,
    )


def _engagement(scopes: list[dict], override: dict | None) -> EngagementMeta:
    src = override if override is not None else (scopes[0].get("engagement", {}) if scopes else {})
    if not isinstance(src, dict):
        src = {}
    return EngagementMeta(
        client=str(src.get("client", "") or ""),
        type=str(src.get("type", "") or ""),
        platform=str(src.get("platform", "") or ""),
        startDate=str(src.get("startDate", "") or ""),
        endDate=str(src.get("endDate", "") or ""),
    )


def build_targets(
    target_scopes: list[dict],
    *,
    engagement: dict | None = None,
) -> TargetsArtefact:
    """Fold per-target ``scope.json`` dicts into one multi-target engagement.

    ``target_scopes`` is a list of ``ScopeArtefact``-shaped dicts, one per
    target. ``engagement`` optionally overrides the engagement metadata (else it
    is inherited from the first target's ``engagement`` block).
    """
    scopes = [s for s in (target_scopes or []) if isinstance(s, dict)]
    targets = [_to_target(s, i) for i, s in enumerate(scopes)]
    _dedupe_ids(targets)
    return TargetsArtefact(
        engagement=_engagement(scopes, engagement),
        targets=targets,
        crossTarget=_cross_target(targets, scopes),
        rollup=_rollup(targets),
    )
