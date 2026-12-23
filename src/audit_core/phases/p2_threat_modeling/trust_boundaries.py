"""
Phase 2.1.1 — Identify Trust Boundaries

Reads actors.json, fingerprint.json, and attack-surface.json to enumerate
trust boundaries.  Each boundary becomes a threat vector for 2.1.2.

→ populates ``threat-model.json  trustBoundaries[]``
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path

from audit_core import jev
from audit_core.jev import Choice, JevResult, Noul, Question, Score
from audit_core.models import ThreatModel, TrustBoundary
from audit_core.runner import log, save_raw

PHASE = "2.1.1"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── boundary-extraction heuristics ─────────────────────────────────────────

_ACTOR_BOUNDARY_TEMPLATES: dict[str, tuple[str, str]] = {
    "owner": ("Privileged role to configuration", "Owner can modify protocol parameters"),
    "admin": ("Privileged role to configuration", "Admin controls operational state"),
    "governance": ("Governance to protocol parameters", "Governance proposals change protocol state"),
    "keeper": ("Keeper to protocol automation", "Keeper triggers automated operations"),
    "relayer": ("Relayer to user transactions", "Relayer submits transactions on behalf of users"),
    "oracle": ("Protocol to oracle", "Oracle provides external data that drives protocol logic"),
    "multisig": ("Multisig to privileged actions", "Multisig controls critical protocol functions"),
    "timelock": ("Timelock to parameter changes", "Timelock delays privileged configuration changes"),
    "proxy_admin": ("Proxy to implementation", "Proxy admin controls implementation upgrades"),
    "pauser": ("Emergency role to protocol state", "Pauser can halt protocol operations"),
    "minter": ("Minter to token supply", "Minter controls token creation"),
    "liquidator": ("Liquidator to user positions", "Liquidator can act on undercollateralised positions"),
}

_UPGRADE_BOUNDARIES: dict[str, tuple[str, str]] = {
    "uups": ("Proxy to implementation (UUPS)", "Implementation self-upgrades via UUPS pattern"),
    "transparent": ("Proxy to implementation (Transparent)", "ProxyAdmin controls implementation slot"),
    "beacon": ("Beacon to implementations", "Beacon controls shared implementation for proxies"),
    "diamond": ("Diamond to facets", "Diamond proxy routes calls to facet implementations"),
    "wasm": ("WASM upgrade to contract code", "update_current_contract_wasm replaces entire contract bytecode"),
}

_COMPOSITION_BOUNDARIES: dict[str, tuple[str, str]] = {
    "vault": ("Strategy / vault to external position", "Vault delegates to external strategies"),
    "router": ("Router to target protocols", "Router forwards calls to external protocols"),
    "aggregator": ("Aggregator to source protocols", "Aggregator combines data from multiple sources"),
    "bridge": ("Protocol to bridge / message endpoint", "Bridge relays messages or value cross-chain"),
    "lending": ("Protocol to external lending market", "Protocol interacts with external lending pools"),
    "dex": ("Protocol to external DEX", "Protocol performs swaps via external DEX"),
}


def _actor_template(actor: dict) -> tuple[str, str] | None:
    """The heuristic ``(template key, riskLevel)`` for *actor*, or ``None``."""
    # Normalise away separators so "Proxy Admin" / "proxy_admin" /
    # "ProxyAdmin" all compare equal, and match the most-specific
    # (longest) template first so "ProxyAdmin" maps to the proxy boundary
    # rather than the generic "admin" one. (#1005)
    name_norm = (actor.get("name") or "").lower().replace(" ", "").replace("_", "")
    trust = (actor.get("trustLevel") or "").lower()
    for key, _template in sorted(
        _ACTOR_BOUNDARY_TEMPLATES.items(),
        key=lambda kv: len(kv[0].replace("_", "")),
        reverse=True,
    ):
        if key.replace("_", "") in name_norm:
            risk = "high" if actor.get("instant") else "medium"
            if trust in ("untrusted", "external"):
                risk = "high"
            return key, risk
    return None


def _boundaries_from_actors(
    actors: dict, answers: Mapping[int, JevResult] | None = None,
) -> list[TrustBoundary]:
    """Extract boundaries implied by actor roles.

    *answers* maps an actor's index in ``actors.json`` to the typed-model
    answer about it (#3741). Without it, which is every run with the model
    off, the substring match below decides alone, exactly as it always has.
    """
    results: list[TrustBoundary] = []

    # Explicit trust boundaries listed in actors.json
    for b_name in actors.get("trustBoundaries", []) or []:
        results.append(TrustBoundary(
            name=b_name,
            crossingData="(from actors.json trustBoundaries)",
            riskLevel="medium",
        ))

    # Boundaries implied by actor types
    for idx, actor in enumerate(actors.get("actors", []) or []):
        trust = (actor.get("trustLevel") or "").lower()
        actor_name = actor.get("name", "")
        picked = _actor_template(actor)
        record: dict = {}
        if answers and idx in answers:
            picked, record = _apply_actor_answer(picked, answers[idx])
        if picked is None:
            continue
        key, risk = picked
        boundary_name, crossing_data = _ACTOR_BOUNDARY_TEMPLATES[key]
        results.append(TrustBoundary(
            name=boundary_name,
            crossingData=crossing_data,
            validation=f"Actor: {actor_name}",
            assumptions=[f"Trust level: {trust}"] if trust else [],
            riskLevel=risk,
            jev={"actors": {str(actor_name): record}} if record else {},
        ))

    # Auth model → user ↔ protocol boundary.
    #
    # "none detected" is not an auth model, it is the absence of a reading, and
    # emitting a boundary whose whole crossing data is `Auth model: none
    # detected` — with empty assumptions and empty validation — puts a row in the
    # list that carries no information at all. On the reported target that row
    # and one fabricated governance boundary were the entire output for a
    # protocol with two distinct admin roles and `onlyAdmin`/`onlySwivel` on 23
    # call sites. A boundary with nothing in it is worse than no boundary: it
    # makes the list look considered. (#3511)
    auth_model = str(actors.get("authModel", "") or "")
    if auth_model and not _is_undetected(auth_model):
        results.append(TrustBoundary(
            name="User to protocol accounting",
            crossingData=f"Auth model: {auth_model}",
            riskLevel="high",
        ))

    return results


# ── typed-decision model: template and risk per actor (#3741) ───────────────
#
# The substring match above is the heuristic the model sits beside. One request
# per actor carries three questions about the same state (the actor record and
# the bodies of the functions it can call): which template, how risky, and
# whether this is a real actor at all. The last one gates only what the MODEL
# would add: a "none detected" actor once emitted an empty boundary (#3511),
# and a model-labelled one would be the same row with more authority.

_RISK_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")

_ACTOR_QUESTIONS: dict[str, Question] = {
    "realActor": Noul(
        "Is this a real actor of the protocol: a principal that holds at least "
        "one power over the code shown, rather than an empty or placeholder "
        "record?"),
    "template": Choice.of(
        "Which trust boundary does this actor's power cross? Judge from the "
        "powers and the functions it can call, not from its name.",
        {k: f"{name}: {crossing}" for k, (name, crossing) in _ACTOR_BOUNDARY_TEMPLATES.items()},
    ),
    "riskLevel": Score(
        "How much damage can this actor do to users' funds or the protocol's "
        "liveness with the powers shown, if it acts against them?",
        _RISK_LEVELS,
    ),
}


def _ask_actor_answers(
    repo: Path, actors: dict, attack_surface: dict, output_dir: Path | None,
) -> dict[int, JevResult]:
    """One request per actor. Empty with the model off: nothing is asked."""
    if not jev.enabled():
        return {}
    from audit_core.phases.p2_threat_modeling import jev_p2

    flows = [f for f in (attack_surface or {}).get("valueFlows") or [] if isinstance(f, dict)][:20]
    requests = []
    index: list[int] = []
    for idx, actor in enumerate((actors or {}).get("actors", []) or []):
        if not isinstance(actor, dict) or not actor.get("name"):
            continue
        terms = jev_p2.terms_of(actor.get("name"), list((actor.get("enforcedBy") or {}).values()),
                                actor.get("powers") or [])
        refs = jev_p2.candidate_functions(repo, terms)
        state = jev_p2.code_state(repo, refs, context={"actor": actor, "valueFlows": flows})
        requests.append((state, _ACTOR_QUESTIONS,
                         f"{jev_p2.THREAT_MODEL}#trustBoundaries[actor={actor.get('name')}]"))
        index.append(idx)
    results = jev_p2.session(output_dir).ask_many(requests)
    return {idx: r for idx, r in zip(index, results, strict=True) if r}


def _apply_actor_answer(
    picked: tuple[str, str] | None, result: JevResult,
) -> tuple[tuple[str, str] | None, dict]:
    """Fold one actor's answers into the heuristic ``(key, risk)``.

    The template answer replaces the substring answer only when its confidence
    clears the bar, and adds a boundary the substring match missed only when
    the actor is answered real. The risk Score replaces the risk only above the
    bar. Every answer used is recorded beside the value it fed.
    """
    from audit_core.phases.p2_threat_modeling import jev_p2

    h_key, h_risk = picked if picked else ("", "")
    key, risk = h_key, h_risk
    record: dict = {}
    real = result.get("realActor")
    if real is not None:
        record["realActor"] = real.record(state=jev.noul_state(real))
    tmpl = result.get("template")
    if tmpl is not None:
        label = jev.choice_label(tmpl)
        if label in _ACTOR_BOUNDARY_TEMPLATES and (h_key or jev.noul_state(real) == "yes"):
            key = label
        record["template"] = tmpl.record(heuristicValue=h_key)
    if not key:
        return None, record
    lvl = result.get("riskLevel")
    if lvl is not None:
        label = jev_p2.score_label(lvl, _RISK_LEVELS)
        if label:
            risk = label
        record["riskLevel"] = lvl.record(heuristicValue=h_risk)
    return (key, risk or "medium"), record


#: What a p1 producer writes when it read nothing, as opposed to a real answer.
_UNDETECTED = ("none detected", "unknown", "not detected", "none", "")


def _is_undetected(value: str) -> bool:
    return value.strip().lower() in _UNDETECTED


def _boundaries_from_fingerprint(fingerprint: dict) -> list[TrustBoundary]:
    """Extract boundaries from upgrade and composition models."""
    results: list[TrustBoundary] = []

    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    for key, (name, crossing) in _UPGRADE_BOUNDARIES.items():
        if key in upgrade_model:
            results.append(TrustBoundary(
                name=name,
                crossingData=crossing,
                assumptions=["Implementation storage layout must be compatible"],
                riskLevel="high",
            ))
            break

    comp_model = (fingerprint.get("compositionModel") or "").lower()
    for key, (name, crossing) in _COMPOSITION_BOUNDARIES.items():
        if key in comp_model:
            results.append(TrustBoundary(
                name=name,
                crossingData=crossing,
                riskLevel="high",
            ))

    # ERC patterns that imply boundaries
    for erc in fingerprint.get("ercsDetected", []) or []:
        erc_lower = erc.lower()
        if "4626" in erc_lower:
            results.append(TrustBoundary(
                name="Vault to underlying asset",
                crossingData="ERC-4626 share/asset boundary",
                assumptions=["Share price calculation is safe from donation attacks"],
                riskLevel="high",
            ))
        if "777" in erc_lower or "1363" in erc_lower:
            results.append(TrustBoundary(
                name=f"Protocol to {erc} token callback",
                crossingData=f"{erc} token callbacks cross trust boundary",
                assumptions=["Reentrancy guards protect callback paths"],
                riskLevel="high",
            ))
        if "721" in erc_lower:
            results.append(TrustBoundary(
                name=f"Protocol to {erc} token callback",
                crossingData=f"{erc} onERC721Received callback crosses trust boundary (_safeMint, safeTransferFrom)",
                assumptions=["Reentrancy guards protect callback paths"],
                riskLevel="high",
            ))
        if "1155" in erc_lower:
            results.append(TrustBoundary(
                name=f"Protocol to {erc} token callback",
                crossingData=f"{erc} onERC1155Received callback crosses trust boundary (safeTransferFrom, safeBatchTransferFrom)",
                assumptions=["Reentrancy guards protect callback paths"],
                riskLevel="high",
            ))

    return results


def _boundaries_from_chain_checks(
    fingerprint: dict, environment: dict | None = None,
) -> list[TrustBoundary]:
    """Extract boundaries from Phase 1 chainChecks and unusual patterns.

    ``chainChecks`` is a field of ``environment.json`` (the Environment model,
    populated by 1.1.3), not the Fingerprint — reading it off the fingerprint
    alone always came back empty in a real pipeline, so the push0 / sequencer /
    multi-chain boundaries never fired. Read environment first, fall back to the
    fingerprint (proven pattern, mirrors environment_audit._environment_assumptions
    and the #962 framework fix). (#1268)
    """
    results: list[TrustBoundary] = []

    cc = (environment or {}).get("chainChecks") or fingerprint.get("chainChecks", {})
    if cc:
        if cc.get("push0Risk"):
            results.append(TrustBoundary(
                name="Compiler to chain EVM version",
                crossingData="PUSH0 opcode used but target chain may not support it",
                assumptions=["Target chain supports PUSH0 (EIP-3855)"],
                riskLevel="high",
            ))
        if cc.get("sequencerAware"):
            results.append(TrustBoundary(
                name="Sequencer to transaction ordering",
                crossingData="Protocol depends on L2 sequencer for tx ordering and liveness",
                assumptions=["Sequencer is honest and available"],
                riskLevel="high",
            ))
        # ``.get(k, [])`` only defaults when the key is *absent*; an explicit
        # ``targetChains: null`` returns None and would crash ``len()``. Coerce.
        chains = cc.get("targetChains") or []
        if len(chains) > 1:
            results.append(TrustBoundary(
                name="Protocol to multi-chain EVM divergence",
                crossingData=f"Deployed across {', '.join(chains[:5])} with potentially different EVM behaviour",
                assumptions=["All target chains have identical opcode behaviour"],
                riskLevel="medium",
            ))
        if cc.get("gasModelRisks"):
            results.append(TrustBoundary(
                name="Protocol to chain gas model",
                crossingData="Gas-dependent logic may behave differently across chains",
                assumptions=[f"Gas model: {r}" for r in cc["gasModelRisks"][:3]],
                riskLevel="medium",
            ))

    # Transient storage (EIP-1153)
    unusual = fingerprint.get("unusualPatterns", []) or []
    if any("tload" in p.lower() or "tstore" in p.lower() or "transient" in p.lower()
           for p in unusual):
        results.append(TrustBoundary(
            name="Transient storage to persistent state",
            crossingData="EIP-1153 transient storage used alongside persistent storage",
            assumptions=[
                "TSTORE clears at transaction end",
                "try/catch does not clear transient storage on revert",
                "Transient slots not shared across unrelated calls",
            ],
            riskLevel="high",
        ))

    # CREATE2 / factory / metamorphic
    creates = sum(
        sf.get("creates", 0)
        for sf in fingerprint.get("structuralFingerprints", []) or []
    )
    has_create2 = any("create2" in p.lower() for p in unusual)
    has_metamorphic = any("metamorphic" in p.lower() for p in unusual)

    if has_create2 or creates > 0:
        results.append(TrustBoundary(
            name="Factory to deployed child",
            crossingData="CREATE2 or factory pattern deploys child contracts with deterministic addresses",
            assumptions=["Deployed bytecode matches expected", "Deploy access control is enforced"],
            riskLevel="medium",
        ))
    if has_metamorphic:
        results.append(TrustBoundary(
            name="CREATE2 to code replacement (metamorphic)",
            crossingData="Metamorphic pattern: SELFDESTRUCT + CREATE2 redeployment replaces code at same address",
            assumptions=["Code at address is immutable after deployment"],
            riskLevel="high",
        ))

    return results


# ── Soroban-specific boundaries ─────────────────────────────────────────

def _boundaries_from_soroban_patterns(
    fingerprint: dict,
    actors: dict,
    attack_surface: dict,
) -> list[TrustBoundary]:
    """Extract trust boundaries specific to Soroban/Stellar Rust contracts."""
    results: list[TrustBoundary] = []

    # Cross-contract invoke boundary
    value_flow = attack_surface.get("valueFlows") or []
    has_invoke = any(
        "invoke" in (vf.get("mechanism") or "").lower()
        or "cross-contract" in (vf.get("mechanism") or "").lower()
        for vf in value_flow
    )
    # Also check fingerprint unusualPatterns or raw data
    unusual = fingerprint.get("unusualPatterns", []) or []
    if has_invoke or any("invoke_contract" in p.lower() for p in unusual):
        results.append(TrustBoundary(
            name="Cross-contract invoke boundary",
            crossingData="invoke_contract / Client calls cross trust boundary to external contract",
            assumptions=[
                "Callee contract is not attacker-controlled",
                "Return values are validated before use",
            ],
            riskLevel="high",
        ))

    # Ledger storage TTL expiry
    # ``.get(k, default)`` only defaults when the key is *absent*; an explicit
    # null (``storagePatterns: null`` or ``temporary: null``) returns None and
    # would crash the ``> 0`` comparison. Coerce container and values.
    storage_patterns = fingerprint.get("storagePatterns") or {}
    has_temporary = (storage_patterns.get("temporary") or 0) > 0
    has_persistent = (storage_patterns.get("persistent") or 0) > 0
    has_ttl = any("ttl" in p.lower() or "extend_ttl" in p.lower() for p in unusual)
    if has_temporary or has_persistent:
        assumptions = []
        if has_temporary:
            assumptions.append(
                "Temporary storage entries expire, so the protocol handles missing data")
        if has_persistent and not has_ttl:
            assumptions.append(
                "Persistent storage TTL not extended, so data may expire unexpectedly")
        results.append(TrustBoundary(
            name="Ledger storage to TTL expiry",
            crossingData="Soroban ledger entries have TTL; expired data is permanently lost",
            assumptions=assumptions or ["Storage TTL is managed correctly"],
            riskLevel="high" if (has_temporary or not has_ttl) else "medium",
        ))

    # Panic / unwrap DoS surface
    panic_count = fingerprint.get("panicCount", 0)
    unwrap_count = fingerprint.get("unwrapCount", 0)
    total_panic = panic_count + unwrap_count
    if total_panic > 0:
        results.append(TrustBoundary(
            name="User input to panic/unwrap DoS",
            crossingData=f"{total_panic} panic/unwrap sites in non-test code; any reachable from external input = DoS",
            assumptions=["All panic paths are unreachable from untrusted input"],
            riskLevel="high" if total_panic > 5 else "medium",
        ))

    # require_auth coverage — mirror the actors-path guard: ``.get(k, "")``
    # returns None (not the default) for ``authModel: null``, so ``.lower()``
    # would crash. Coerce to "" first.
    auth_model = actors.get("authModel") or ""
    if "require_auth" in auth_model.lower():
        missing_auth = actors.get("missingAuthFunctions", []) or []
        if missing_auth:
            results.append(TrustBoundary(
                name="Public function without require_auth",
                crossingData=f"{len(missing_auth)} public functions lack require_auth: {', '.join(missing_auth[:5])}",
                assumptions=["All state-changing public functions are auth-gated"],
                riskLevel="high",
            ))

    # SEP-41 token standard boundary
    ercs = fingerprint.get("ercsDetected", []) or []
    for erc in ercs:
        erc_lower = erc.lower()
        if "sep-41" in erc_lower or "sep41" in erc_lower:
            results.append(TrustBoundary(
                name="Protocol to SEP-41 token interface",
                crossingData="SEP-41 token standard: transfer/approve/allowance boundary",
                assumptions=["require_auth enforced on all token mutations"],
                riskLevel="high",
            ))
        if "sep-10" in erc_lower or "sep10" in erc_lower:
            results.append(TrustBoundary(
                name="Protocol to Stellar authentication (SEP-10)",
                crossingData="SEP-10 web authentication used for off-chain identity verification",
                assumptions=["Challenge/response is not replayable"],
                riskLevel="medium",
            ))

    # Resource limits boundary (Soroban has CPU + memory instruction limits)
    if any("resource" in p.lower() or "budget" in p.lower() for p in unusual):
        results.append(TrustBoundary(
            name="Transaction to Soroban resource limits",
            crossingData="Soroban enforces CPU and memory instruction budgets per transaction",
            assumptions=["Contract operations fit within resource limits"],
            riskLevel="medium",
        ))

    return results


def _boundaries_from_attack_surface(
    attack_surface: dict,
    answers: Mapping[int, tuple[JevResult, bool]] | None = None,
    filtered: list[dict] | None = None,
) -> list[TrustBoundary]:
    """Extract boundaries from dependencies and async boundaries.

    Only dependencies with evidence of runtime use become boundaries: see
    :func:`_is_runtime_dependency`. *answers* maps a dependency's index to the
    typed-model answer about it and whether in-scope source imports it
    (#3742); every dependency kept out while the model was asked is appended
    to *filtered* with its probability and decision id.
    """
    results: list[TrustBoundary] = []

    for idx, dep in enumerate(attack_surface.get("dependencies", []) or []):
        dep_name = dep.get("name", "")
        dep_type = dep.get("type", "")
        # A build-time devDependency is not a runtime trust boundary. Emitting
        # one per npm package turned 8 real boundaries into 53, and every
        # consumer inherited the noise: the attack-tree enumeration produced 45
        # scenarios named "Exploit boundary: Protocol to eslint". Only a
        # dependency whose code the contracts actually import can carry data
        # across a trust boundary at runtime. (#3313)
        runtime = _is_runtime_dependency(dep)
        record: dict = {}
        if dep_name and answers and idx in answers:
            runtime, record = _apply_dependency_answer(runtime, *answers[idx])
            if not runtime and filtered is not None:
                filtered.append({"name": dep_name, **record})
        if dep_name and not runtime:
            continue
        if dep_name:
            results.append(TrustBoundary(
                name=f"Protocol to {dep_name}",
                crossingData=f"External dependency ({dep_type})",
                assumptions=dep.get("bugFamilies", []),
                riskLevel="medium",
                jev={"runtimeDependency": record} if record else {},
            ))

    for ab in attack_surface.get("asyncBoundaries", []) or []:
        pattern = ab.get("pattern", "")
        if pattern:
            results.append(TrustBoundary(
                name=f"Async boundary: {pattern}",
                crossingData="Asynchronous state transition",
                assumptions=["Settlement ordering is correct"],
                riskLevel="medium",
            ))

    return results


# Ranking used to pick the strictest riskLevel when two boundaries collide on
# name; an unknown/empty level ranks below every real one so it never wins.
_RISK_RANK: dict[str, int] = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def _is_runtime_dependency(dep: dict) -> bool:
    """Whether *dep* can carry data across a trust boundary at runtime.

    An ``npm`` row comes straight from ``package.json`` and is mostly build
    tooling: eslint, prettier, husky, mocha, typescript. Emitting a boundary per
    package turned 8 real boundaries into 53 and every consumer inherited the
    noise, most visibly as 45 attack scenarios named "Exploit boundary: Protocol
    to eslint". A package the contracts never import cannot be crossed at
    runtime, so require **evidence of use** — the files that reference it, or
    the bug families it contributes. Dependencies discovered from the source
    itself (a signature scheme, a security mixin) carry that evidence already
    and are unaffected. (#3313)
    """
    if str(dep.get("type") or "") != "npm":
        return True
    return bool(dep.get("files")) or bool(dep.get("bugFamilies"))


# ── typed-decision model: is the dependency crossed at runtime? (#3742) ─────
#
# The evidence test above reads package metadata. The model reads the import
# sites and the functions that name the dependency, and answers whether
# in-scope code calls it at runtime. A "no" keeps the dependency out and lists
# it under threat-model.json `jev.filteredDependencies` with its decision id;
# a "yes" can add a dependency the metadata test dropped only when in-scope
# source imports it, so the boundary count never exceeds what the code
# imports; an unsure answer leaves the metadata test standing.

_RUNTIME_DEPENDENCY = {
    "runtime": Noul(
        "Is this dependency called at runtime by the in-scope contracts shown "
        "(its code is linked, inherited or called on-chain), rather than used "
        "only for building, testing, linting or deployment?"),
}


def _ask_dependency_answers(
    repo: Path, attack_surface: dict, output_dir: Path | None,
) -> dict[int, tuple[JevResult, bool]]:
    """One request per named dependency. Empty with the model off."""
    if not jev.enabled():
        return {}
    from audit_core.phases.p2_threat_modeling import jev_p2

    requests = []
    meta: list[tuple[int, bool]] = []
    for idx, dep in enumerate((attack_surface or {}).get("dependencies", []) or []):
        name = str((dep or {}).get("name") or "") if isinstance(dep, dict) else ""
        if not name:
            continue
        sites = jev_p2.import_sites(repo, name)
        refs = jev_p2.candidate_functions(repo, jev_p2.terms_of(name))
        state = jev_p2.code_state(repo, refs, context={
            "dependency": {k: dep.get(k) for k in ("name", "type", "files", "declaredRange")},
            "importSites": sites,
        })
        requests.append((state, _RUNTIME_DEPENDENCY,
                         f"{jev_p2.THREAT_MODEL}#trustBoundaries[dependency={name}]"))
        meta.append((idx, bool(sites)))
    results = jev_p2.session(output_dir).ask_many(requests)
    return {idx: (r, imported) for (idx, imported), r in zip(meta, results, strict=True) if r}


def _apply_dependency_answer(
    heuristic: bool, result: JevResult, imported: bool,
) -> tuple[bool, dict]:
    a = result.get("runtime")
    if a is None:
        return heuristic, {}
    state = jev.noul_state(a)
    keep = heuristic
    if state == "no":
        keep = False
    elif state == "yes" and imported:
        keep = True
    return keep, a.record(heuristicValue=heuristic, importedInScope=imported)


def _merge_text(existing: str, addition: str) -> str:
    """Union two boundary text fields, dropping empties and repeats."""
    parts = [p for p in existing.split("; ") if p]
    for p in addition.split("; "):
        if p and p not in parts:
            parts.append(p)
    return "; ".join(parts)


def _dedup_boundaries(boundaries: list[TrustBoundary]) -> list[TrustBoundary]:
    """Collapse same-name boundaries by *merging* them, not first-wins.

    ``_ACTOR_BOUNDARY_TEMPLATES`` deliberately maps several actors onto one
    boundary name (owner and admin both → "Privileged role ↔ configuration"),
    so keeping only the first occurrence discarded everything the later actors
    contributed. actors.json is emitted sorted by name, so a non-instant
    ``admin`` (riskLevel "medium") preceding an instant ``owner`` (riskLevel
    "high") silently downgraded the boundary to medium and dropped the owner
    from ``validation`` — the auditor never saw the higher-risk actor at all.
    Merge instead: strictest riskLevel wins and the text/assumption fields
    union, so a name collision can only ever add signal. (#2533)
    """
    merged: dict[str, TrustBoundary] = {}
    order: list[str] = []
    for b in boundaries:
        prior = merged.get(b.name)
        if prior is None:
            # Copy so merging never mutates the caller's boundary objects.
            merged[b.name] = replace(b, assumptions=list(b.assumptions),
                                     jev={k: dict(v) for k, v in b.jev.items()})
            order.append(b.name)
            continue
        # Two actors that map onto one boundary each keep their own answer.
        for k, v in b.jev.items():
            prior.jev.setdefault(k, {}).update(v)
        if _RISK_RANK.get(b.riskLevel, 0) > _RISK_RANK.get(prior.riskLevel, 0):
            prior.riskLevel = b.riskLevel
        prior.crossingData = _merge_text(prior.crossingData, b.crossingData)
        prior.validation = _merge_text(prior.validation, b.validation)
        for assumption in b.assumptions:
            if assumption not in prior.assumptions:
                prior.assumptions.append(assumption)
    return [merged[name] for name in order]


def _empty_upstream_note(
    actors: dict, fingerprint: dict, attack_surface: dict,
) -> str:
    """Say the boundary set was derived from nothing, when it was. (#3511)

    Every boundary here is derived from a p1 artefact. When those artefacts are
    empty the enumeration is empty by construction, and the correct output is
    "UNKNOWN" plus the name of the producer to re-run — not a short list that
    reads as the target's whole trust surface. On the reported target the p1
    control-plane data had been zeroed by the `test/`-path classifier (#3499),
    which is exactly why `authModel` came back "none detected" on a codebase
    with `onlyAdmin`/`onlySwivel` on 23 call sites.
    """
    auth = str((actors or {}).get("authModel", "") or "")
    empty = []
    if not (actors or {}).get("actors"):
        empty.append("actors.json:actors (control_plane_scan)")
    if _is_undetected(auth):
        empty.append(f"actors.json:authModel={auth or 'absent'!r} "
                     f"(control_plane_scan)")
    if not (fingerprint or {}).get("scope", {}).get("sourceContracts"):
        empty.append("fingerprint.json:scope.sourceContracts (surface_scan)")
    if not empty:
        return ""
    return (
        "DEGRADED: the trust-boundary enumeration is derived entirely from p1 "
        "artefacts, and these came back empty: " + "; ".join(empty) + ". The "
        "boundaries listed are whatever survived that, NOT the target's trust "
        "surface. Re-run the named producers and check p1 was not zeroed by a "
        "scope misclassification (#3499). UNKNOWN, not clean."
    )


# ── orchestrator ────────────────────────────────────────────────────────────

def run_trust_boundaries(
    repo: Path,
    actors: dict,
    fingerprint: dict,
    attack_surface: dict,
    existing_tm: dict,
    *,
    environment: dict | None = None,
    output_dir: Path | None = None,
) -> ThreatModel:
    """Phase 2.1.1 — identify trust boundaries.

    Returns a :class:`ThreatModel` with ``trustBoundaries`` populated.
    Other ThreatModel fields are preserved from *existing_tm*.
    """
    _log("starting trust boundary identification")

    boundaries: list[TrustBoundary] = []
    boundaries.extend(_boundaries_from_actors(
        actors, _ask_actor_answers(repo, actors, attack_surface, output_dir)))
    boundaries.extend(_boundaries_from_fingerprint(fingerprint))

    # Framework lives in environment.json (detect_framework → env.framework),
    # not the Fingerprint — reading it off the fingerprint always came back
    # empty, so the Soroban branch never ran and Rust targets got EVM
    # chain-check boundaries. Read environment first (substring match,
    # consistent with the P1 tool dispatchers), fall back to fingerprint. (#962)
    framework = (
        (environment or {}).get("framework")
        or fingerprint.get("framework")
        or ""
    ).lower()
    is_soroban = "soroban" in framework

    if is_soroban:
        _log("Soroban target detected, using Soroban boundary heuristics")
        boundaries.extend(_boundaries_from_soroban_patterns(
            fingerprint, actors, attack_surface,
        ))
    else:
        boundaries.extend(_boundaries_from_chain_checks(fingerprint, environment))

    filtered_deps: list[dict] = []
    boundaries.extend(_boundaries_from_attack_surface(
        attack_surface, _ask_dependency_answers(repo, attack_surface, output_dir),
        filtered_deps))
    boundaries = _dedup_boundaries(boundaries)

    _log(f"identified {len(boundaries)} trust boundaries")

    result = ThreatModel(trustBoundaries=boundaries)
    limitation = _empty_upstream_note(actors, fingerprint, attack_surface)
    if limitation:
        _log(limitation)
        result.notes = limitation

    # Preserve existing fields. ``externalStateDependencies`` is owned by 2.1.3
    # (environment_audit) and only ever populated there; omitting it here meant
    # the read-modify-write merge at the CLI/MCP call sites
    # (``out = existing_tm.copy(); out.update(result.to_dict())``) overwrote a
    # populated array with this fresh ThreatModel's empty default. A targeted
    # re-run of 2.1.1 after 2.1.3 therefore erased the oracle-manipulation
    # surface: boundary_analysis's unvalidated-oracle filter and the renderer's
    # "External State Dependencies" table both then read empty as clean rather
    # than as never-produced. Mirrors boundary_analysis's preserve tuple. (#2499)
    if existing_tm:
        for key in ("protocol", "date", "auditor", "environmentAssumptions",
                     "riskClusters", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "externalStateDependencies",
                     "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)
    if filtered_deps:
        from audit_core.phases.p2_threat_modeling.jev_p2 import merge_tm_jev

        merge_tm_jev(result, existing_tm, "filteredDependencies", filtered_deps)

    # Summary
    lines = [
        "=== Phase 2.1.1: Identify Trust Boundaries ===",
        "",
        f"Total boundaries: {len(boundaries)}",
        "",
    ]
    for i, b in enumerate(boundaries, 1):
        lines.extend([
            f"--- Boundary {i} ---",
            f"  Name: {b.name}",
            f"  Crossing data: {b.crossingData}",
            f"  Validation: {b.validation}",
            f"  Assumptions: {b.assumptions}",
            f"  Risk level: {b.riskLevel}",
            "",
        ])
    save_raw(output_dir, "trust-boundaries", "\n".join(lines))

    _log("done")
    return result
