"""
Phase 2.1.1 — Identify Trust Boundaries

Reads actors.json, fingerprint.json, and attack-surface.json to enumerate
trust boundaries.  Each boundary becomes a threat vector for 2.1.2.

→ populates ``threat-model.json  trustBoundaries[]``
"""

from __future__ import annotations

from dataclasses import replace
from pathlib import Path

from audit_core.jev import Choice, JevAnswer, Noul, Question, Score
from audit_core.models import ThreatModel, TrustBoundary
from audit_core.phases.p2_threat_modeling.jev_support import (
    P2_CHOICE_THRESHOLD,
    P2_NOUL_THRESHOLD,
    merge_suppressed,
    session,
    stamp,
)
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


def _heuristic_actor_template(actor: dict) -> str | None:
    """The template key the actor's NAME selects, or ``None``.

    Normalise away separators so "Proxy Admin" / "proxy_admin" / "ProxyAdmin"
    all compare equal, and match the most-specific (longest) template first so
    "ProxyAdmin" maps to the proxy boundary rather than the generic "admin"
    one. (#1005)
    """
    name_norm = (actor.get("name") or "").lower().replace(" ", "").replace("_", "")
    for key in sorted(_ACTOR_BOUNDARY_TEMPLATES,
                      key=lambda k: len(k.replace("_", "")), reverse=True):
        if key.replace("_", "") in name_norm:
            return key
    return None


def _heuristic_actor_risk(actor: dict) -> str:
    trust = (actor.get("trustLevel") or "").lower()
    risk = "high" if actor.get("instant") else "medium"
    if trust in ("untrusted", "external"):
        risk = "high"
    return risk


# ── 2.1: the actor's template and risk from what the actor can do (#3741) ──

#: The ``riskLevel`` rungs the Score is asked over, lowest first.
ACTOR_RISK_LEVELS: tuple[str, ...] = ("low", "medium", "high")
_NO_TEMPLATE = "none"


def actor_questions() -> dict[str, Question]:
    """Three questions per actor, asked in one request.

    The longest-substring match reads only the actor's NAME, so a role called
    ``guardian`` that can upgrade the implementation gets no boundary and one
    called ``feeAdmin`` gets the generic admin one whatever it can do. The
    state carries the powers and the modifiers that grant them, which is what
    the boundary is actually about.
    """
    return {
        "real": Noul(
            "Is this a real actor that holds at least one power in the code, rather "
            "than a placeholder such as 'none detected' or an empty record?"),
        "template": Choice(
            "Which trust boundary does this actor's power cross? Judge from its "
            "powers and the modifiers that grant them, not from its name alone.",
            {k: f"{name}: {desc}" for k, (name, desc) in _ACTOR_BOUNDARY_TEMPLATES.items()}
            | {_NO_TEMPLATE: "none of these boundaries fits this actor"},
        ),
        "risk": Score(
            "How much damage could this actor do by abusing or losing control of "
            "its powers, given what value those functions can reach?",
            ACTOR_RISK_LEVELS,
        ),
    }


def actor_state(actor: dict, value_flow: dict | None = None) -> dict:
    """The actor record plus the value-flow facts its powers can reach."""
    rec = {k: actor.get(k) for k in ("name", "type", "trustLevel", "powers", "enforcedBy",
                                     "instant", "timelocked", "timelockDelay") if actor.get(k)}
    state: dict = {"actor": rec}
    custody = (value_flow or {}).get("valueCustody")
    if custody:
        state["valueCustody"] = custody
    return state


def _apply_actor_answers(
    key: str | None, risk: str, answers: dict[str, JevAnswer],
) -> tuple[str | None, str, dict]:
    """Fold one actor's answers over its heuristic ``(template, risk)``. Pure.

    The "is this a real actor?" Noul gates only the MODEL's labels: below the
    threshold the substring answer stands exactly as before, so the #3511
    empty boundary cannot come back wearing a decision id. A template Choice
    replaces the substring answer only when its confidence clears
    ``P2_CHOICE_THRESHOLD``; ``none`` above the threshold drops a boundary the
    name alone invented. The substring answer is kept as ``heuristicValue``.
    """
    stamps: dict = {}
    real = answers.get("real")
    if real is not None and not real.holds(P2_NOUL_THRESHOLD):
        return key, risk, stamps
    tmpl = answers.get("template")
    if tmpl is not None:
        label = tmpl.label(P2_CHOICE_THRESHOLD)
        if label in _ACTOR_BOUNDARY_TEMPLATES or label == _NO_TEMPLATE:
            stamps["template"] = stamp(tmpl, key or "", value=label)
            key = None if label == _NO_TEMPLATE else label
    score = answers.get("risk")
    if score is not None and key is not None:
        stamps["riskLevel"] = stamp(score, risk)
        risk = ACTOR_RISK_LEVELS[min(score.level(), len(ACTOR_RISK_LEVELS) - 1)]
    return key, risk, stamps


def _boundaries_from_actors(
    actors: dict,
    actor_answers: dict[int, dict[str, JevAnswer]] | None = None,
) -> list[TrustBoundary]:
    """Extract boundaries implied by actor roles.

    *actor_answers* maps an actor's index in ``actors.json`` to its Jev
    answers (2.1). ``None`` (no key) is the substring behaviour exactly.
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
        key = _heuristic_actor_template(actor)
        risk = _heuristic_actor_risk(actor)
        jev_stamp: dict = {}
        answers = (actor_answers or {}).get(idx)
        if answers:
            key, risk, jev_stamp = _apply_actor_answers(key, risk, answers)
        if key is None:
            continue
        boundary_name, crossing_data = _ACTOR_BOUNDARY_TEMPLATES[key]
        results.append(TrustBoundary(
            name=boundary_name,
            crossingData=crossing_data,
            validation=f"Actor: {actor_name}",
            assumptions=[f"Trust level: {trust}"] if trust else [],
            riskLevel=risk,
            jev=jev_stamp,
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
    runtime_answers: dict[str, JevAnswer] | None = None,
    filtered: list[dict] | None = None,
) -> list[TrustBoundary]:
    """Extract boundaries from dependencies and async boundaries.

    Only dependencies with evidence of runtime use become boundaries: see
    :func:`_is_runtime_dependency`. With *runtime_answers* (2.2, dependency
    name to the "called at runtime?" Noul) the answer decides instead, the
    heuristic boolean is kept as ``heuristicValue``, and every dependency the
    answer keeps out is appended to *filtered* with its probability, so the
    agent can restore one. (#3742)
    """
    results: list[TrustBoundary] = []

    for dep in attack_surface.get("dependencies", []) or []:
        dep_name = dep.get("name", "")
        dep_type = dep.get("type", "")
        # A build-time devDependency is not a runtime trust boundary. Emitting
        # one per npm package turned 8 real boundaries into 53, and every
        # consumer inherited the noise: the attack-tree enumeration produced 45
        # scenarios named "Exploit boundary: Protocol to eslint". Only a
        # dependency whose code the contracts actually import can carry data
        # across a trust boundary at runtime. (#3313)
        heuristic = _is_runtime_dependency(dep)
        answer = (runtime_answers or {}).get(dep_name) if dep_name else None
        jev_stamp: dict = {}
        if answer is not None:
            if not answer.holds(P2_NOUL_THRESHOLD):
                if filtered is not None:
                    filtered.append({"name": dep_name, "type": dep_type,
                                     **stamp(answer, heuristic)})
                continue
            jev_stamp = {"runtimeDependency": stamp(answer, heuristic)}
        elif dep_name and not heuristic:
            continue
        if dep_name:
            results.append(TrustBoundary(
                name=f"Protocol to {dep_name}",
                crossingData=f"External dependency ({dep_type})",
                assumptions=dep.get("bugFamilies", []),
                riskLevel="medium",
                jev=jev_stamp,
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


# ── 2.2: is the dependency called at runtime by in-scope code? (#3742) ─────

RUNTIME_DEPENDENCY = Noul(
    "Is this dependency called or inherited at runtime by the in-scope contract "
    "code, as opposed to build, test, lint or deploy tooling?",
    true="In-scope code imports and uses it, so its code runs on chain.",
    false="It is tooling or unused; no in-scope contract executes its code.",
)

#: Import sites per dependency in the state. The question is about use, and
#: a dozen import lines answer it as well as a hundred.
_MAX_IMPORT_SITES = 12


def dependency_state(repo: Path | None, dep: dict) -> dict:
    """The dependency record plus the in-scope lines that import it."""
    name = str(dep.get("name") or "")
    rec = {k: dep.get(k) for k in ("name", "type", "declaredRange", "files",
                                   "bugFamilies") if dep.get(k)}
    sites: list[str] = []
    if repo is not None and name:
        for rel in (dep.get("files") or [])[:_MAX_IMPORT_SITES]:
            try:
                text = (Path(repo) / str(rel)).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            for n, line in enumerate(text.splitlines(), 1):
                if "import" in line and name in line:
                    sites.append(f"{rel}:{n}: {line.strip()}")
                    if len(sites) >= _MAX_IMPORT_SITES:
                        break
            if len(sites) >= _MAX_IMPORT_SITES:
                break
    return {"dependency": rec, "importSites": sites}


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
            merged[b.name] = replace(b, assumptions=list(b.assumptions), jev=dict(b.jev))
            order.append(b.name)
            continue
        if _RISK_RANK.get(b.riskLevel, 0) > _RISK_RANK.get(prior.riskLevel, 0):
            prior.riskLevel = b.riskLevel
            # The stamp travels with the value it explains: a riskLevel that
            # won the merge brings its own provenance, or none. (#3741)
            prior.jev.pop("riskLevel", None)
            if "riskLevel" in b.jev:
                prior.jev["riskLevel"] = b.jev["riskLevel"]
        for k, v in b.jev.items():
            if k != "riskLevel":
                prior.jev.setdefault(k, v)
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


# ── the Jev shell (2.1, 2.2) ────────────────────────────────────────────────


def _ask_jev(
    repo: Path | None,
    actors: dict,
    attack_surface: dict,
    *,
    output_dir: Path | None,
    value_flow: dict | None = None,
) -> tuple[dict[int, dict[str, JevAnswer]], dict[str, JevAnswer], str]:
    """Ask the 2.1 actor questions and the 2.2 runtime Noul. The shell.

    Returns ``(actor answers by index, runtime answers by dependency name,
    skippedReason)``. With no key it builds no state and returns empty maps,
    so the boundaries come out byte-identical to the heuristic run.
    """
    actor_answers: dict[int, dict[str, JevAnswer]] = {}
    runtime_answers: dict[str, JevAnswer] = {}
    with session(output_dir) as js:
        if not js.enabled:
            return actor_answers, runtime_answers, js.skippedReason
        actor_list = [(i, a) for i, a in enumerate(actors.get("actors", []) or [])
                      if isinstance(a, dict)]
        qs = actor_questions()
        results = js.ask_many(
            [(actor_state(a, value_flow), qs) for _, a in actor_list],
            consumers=[f"p2_threat_modeling/threat-model.json#trustBoundaries"
                       f"[actor={a.get('name', '')}]" for _, a in actor_list],
        )
        reason = ""
        for (i, _), res in zip(actor_list, results, strict=True):
            if res.answers:
                actor_answers[i] = res.answers
            else:
                reason = reason or res.skippedReason
        deps = [d for d in attack_surface.get("dependencies", []) or []
                if isinstance(d, dict) and d.get("name")]
        dep_results = js.ask_many(
            [(dependency_state(repo, d), {"runtime": RUNTIME_DEPENDENCY}) for d in deps],
            consumers=[f"p2_threat_modeling/threat-model.json#trustBoundaries"
                       f"[dependency={d['name']}]" for d in deps],
        )
        for d, res in zip(deps, dep_results, strict=True):
            ans = res.get("runtime")
            if ans is not None:
                runtime_answers[str(d["name"])] = ans
            else:
                reason = reason or res.skippedReason
    return actor_answers, runtime_answers, reason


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
    value_flow: dict | None = None,
) -> ThreatModel:
    """Phase 2.1.1 — identify trust boundaries.

    Returns a :class:`ThreatModel` with ``trustBoundaries`` populated.
    Other ThreatModel fields are preserved from *existing_tm*.
    """
    _log("starting trust boundary identification")

    actor_answers, runtime_answers, jev_skipped = _ask_jev(
        repo, actors, attack_surface, output_dir=output_dir, value_flow=value_flow,
    )
    filtered: list[dict] = []

    boundaries: list[TrustBoundary] = []
    boundaries.extend(_boundaries_from_actors(actors, actor_answers))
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

    boundaries.extend(_boundaries_from_attack_surface(
        attack_surface, runtime_answers, filtered))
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
    result.jevSuppressed = merge_suppressed(existing_tm, "filteredDependencies", filtered)
    if jev_skipped and (actor_answers or runtime_answers):
        _log(f"Jev answered part of the boundary set: {jev_skipped}")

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
