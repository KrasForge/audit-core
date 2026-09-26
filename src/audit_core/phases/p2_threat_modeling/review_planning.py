"""
Phase 2.2 — Review Planning and Prioritization

Builds the review queue and trace specs from risk clusters, attack
surface, actors, and fingerprint data.  Functions and flows are ranked
by audit value rather than file order.

→ populates ``threat-model.json  reviewQueue[]``, ``traceSpecs[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.jev import JevAnswer, Score
from audit_core.jev_state import function_state
from audit_core.models import ReviewQueueEntry, ThreatModel, TraceSpec
from audit_core.phases.p2_threat_modeling.jev_support import FunctionIndex, session, stamp
from audit_core.runner import log, run, save_raw, which

PHASE = "2.2"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── priority tier classification ───────────────────────────────────────────

# keyword → (priority, tier-label)
_CRITICAL_KEYWORDS: list[tuple[str, str]] = [
    ("deposit", "deposit/mint"),
    ("mint", "deposit/mint"),
    ("withdraw", "withdraw/redeem/claim"),
    ("redeem", "withdraw/redeem/claim"),
    ("claim", "withdraw/redeem/claim"),
    ("borrow", "borrow/repay/liquidate"),
    ("repay", "borrow/repay/liquidate"),
    ("liquidat", "borrow/repay/liquidate"),
    # AMM/DEX and staking core value movement — the single most value-moving
    # entry points on those targets, previously unranked → defaulted to MEDIUM.
    ("swap", "swap/trade"),
    ("stake", "stake/unstake"),
    ("unstake", "stake/unstake"),
    ("bridge", "bridge receive/finalize"),
    ("finalize", "bridge receive/finalize"),
    ("retry", "bridge receive/finalize"),
    ("oracle", "oracle-dependent mutation"),
    # getprice/getPrice is a HIGH valuation function per doc 2.2 (see
    # _HIGH_KEYWORDS), not CRITICAL — only price *mutations* are critical. (#997)
    # Price WRITES come in many spellings beyond updatePrice; all are critical.
    ("updateprice", "oracle-dependent mutation"),
    ("setprice", "oracle-dependent mutation"),
    ("pushprice", "oracle-dependent mutation"),
    ("reportprice", "oracle-dependent mutation"),
    ("submitprice", "oracle-dependent mutation"),
    ("transmit", "oracle-dependent mutation"),
    ("fee", "fee minting/share issuance"),
    ("issueshare", "fee minting/share issuance"),
    ("upgrade", "upgrade auth/initializer"),
    ("initialize", "upgrade auth/initializer"),
    ("rescue", "rescue/sweep/emergency"),
    ("sweep", "rescue/sweep/emergency"),
    ("emergency", "rescue/sweep/emergency"),
    # bare pause/unpause is HIGH per doc 2.2 (see _HIGH_KEYWORDS); an
    # emergency-pause still matches "emergency" above and stays critical. (#997)
    ("delegatecall", "arbitrary external calls"),
    ("rebalance", "rebalancer/strategy"),
    ("harvest", "rebalancer/strategy"),
    ("settle", "settlement queue processing"),
    ("processqueue", "settlement queue processing"),
    ("flashloan", "flash loan entry/callback"),
    ("flash", "flash loan entry/callback"),
]

_HIGH_KEYWORDS: list[tuple[str, str]] = [
    ("converttoshares", "preview math"),
    ("converttoassets", "preview math"),
    ("previewdeposit", "preview math"),
    ("previewmint", "preview math"),
    ("previewwithdraw", "preview math"),
    ("previewredeem", "preview math"),
    ("totalassets", "valuation function"),
    ("totaldebt", "valuation function"),
    ("getprice", "valuation function"),
    ("rewardpertoken", "reward accrual"),
    ("earned", "reward accrual"),
    ("compound", "reward accrual"),
    ("pause", "pause/unpause"),
    ("unpause", "pause/unpause"),
    ("schedule", "governance scheduling"),
    ("execute", "governance execution"),
    ("propose", "governance scheduling"),
]


def _refining_high_tier(critical_kw: str, name_lower: str) -> str | None:
    """Return the HIGH tier when a HIGH keyword refines *critical_kw*.

    A HIGH keyword that *contains* the critical keyword that matched is a
    more specific spelling of the same token: ``previewDeposit`` is ERC-4626
    preview math, not a deposit.  Because the critical list is scanned first
    and matches on a bare substring, the four ``preview*`` HIGH entries were
    unreachable and pure-view previews were queued as CRITICAL. (#2552)
    Only a superstring counts — ``execute``/``pause`` do not contain
    ``swap``/``emergency``, so ``executeSwap`` and ``emergencyPause`` stay
    critical as documented above.
    """
    for high_kw, tier in _HIGH_KEYWORDS:
        if len(high_kw) > len(critical_kw) and critical_kw in high_kw:
            if high_kw in name_lower:
                return tier
    return None


def _classify_entry_point(name: str) -> tuple[int, str]:
    """Return (priority, tier) for a function name.  Lower = higher priority."""
    name_lower = name.lower().replace("_", "")
    for kw, tier in _CRITICAL_KEYWORDS:
        if kw in name_lower:
            refined = _refining_high_tier(kw, name_lower)
            if refined is not None:
                return 2, refined
            return 1, tier
    for kw, tier in _HIGH_KEYWORDS:
        if kw in name_lower:
            return 2, tier
    return 3, "medium"


# ── entry-point extraction from attack-surface / fingerprint ───────────────

def _extract_entry_points(
    attack_surface: dict,
    fingerprint: dict,
) -> list[dict]:
    """Pull function-level entry points from existing JSON artefacts."""
    entries: list[dict] = []

    # From attack-surface.attackSurface[]
    for item in attack_surface.get("attackSurface", []):
        target = item.get("target", "")
        if target:
            entries.append({
                "entryPoint": target,
                "rationale": item.get("rationale", ""),
                "accessControl": item.get("priority", ""),
            })

    # From fingerprint structural data
    for sf in fingerprint.get("structuralFingerprints", []):
        for fb in sf.get("functionBoundaries", []):
            # `FunctionBoundary.name` is a dataclass field defaulting to "" and
            # is serialised via `asdict`, so the key is ALWAYS present — the
            # `dict.get` default only fires on an absent key and the
            # selector fallback never ran. Every boundary of a contract with no
            # recovered ABI (no `abi` in the build artefact, an unverified
            # on-chain target) was therefore dropped from the review queue
            # instead of being queued under its selector. (#3221)
            name = fb.get("name") or ""
            selector = (fb.get("selector") or "").strip()
            if selector and not selector.startswith("0x"):
                selector = f"0x{selector}"
            entry_point = name or selector
            if entry_point:
                entries.append({
                    "entryPoint": entry_point,
                    "rationale": "structural fingerprint",
                    "accessControl": "",
                    # A boundary known only by its 4-byte selector carries no
                    # semantics to tier on: hex digits spell keywords by
                    # accident (`0x1feeab12` contains "fee"), which would
                    # invent a CRITICAL entry out of coincidence. Flag it so
                    # the queue leaves it at the medium default. (#3221)
                    "unnamed": not name,
                })

    # From ABI fingerprints
    for af in fingerprint.get("abiFingerprints", []):
        for abi_entry in af.get("recoveredABI", []):
            name = abi_entry.get("name", "")
            mutability = abi_entry.get("mutability", "")
            kind = str(abi_entry.get("type") or "function").lower()
            # An EVENT has no `mutability`, so `"" not in ("view","pure")` let it
            # through and `Settled` — declared in `ILiquidator.sol`, emitted in
            # `DutchAuctionLiquidator` — was queued as a review locus and funded
            # an hour of the budget. An event cannot carry a bug. (#3570)
            if kind not in ("function", "fallback", "receive"):
                continue
            if name and mutability not in ("view", "pure"):
                entries.append({
                    "entryPoint": name,
                    "rationale": f"ABI entry ({mutability})",
                    "accessControl": "",
                })

    return entries


def _extract_untested_paths(attack_surface: dict) -> list[str]:
    """Get critical untested paths from test coverage analysis."""
    coverage = attack_surface.get("testCoverage", {})
    paths: list[str] = []
    paths.extend(coverage.get("untestedCriticalPaths", []))
    paths.extend(coverage.get("untestedPrivilegedFunctions", []))
    paths.extend(coverage.get("zeroCoverage", []))
    return paths


def _scope_filter_paths(
    paths: list[str], scope: dict | None,
) -> tuple[list[str], str]:
    """Narrow file-ish *paths* to the p0 scope's lists, recording the drop.

    ``run_review_planning`` never took a *scope* at all, so anything that reached
    ``attack-surface.json``'s coverage block became a review-queue entry
    regardless of whether the engagement covered it. On a real run
    ``environment.json`` had been generated against a *reconstructed dependency
    workspace*, so its ``zeroCoverage`` listed 21 ``node_modules/`` files —
    and 21 of the resulting 76 review-queue entries pointed a reviewer at
    dependency code that was not in scope, presented identically to the audited
    contracts. ``surface_sweep`` already guards itself this way and was
    unaffected on the same run, which is why the semantics here are deliberately
    identical to its ``_scope_filter`` (#2483) rather than newly invented. (#3301)
    """
    scope = scope or {}
    # an explicit ``null`` in scope.json reaches ``.get`` as None, not as an
    # absent key, so ``or []`` is required here
    in_scope = [s for s in (scope.get("inScope") or []) if isinstance(s, str) and s]
    out_scope = [s for s in (scope.get("outOfScope") or []) if isinstance(s, str) and s]
    if not in_scope and not out_scope:
        return list(paths), ""
    kept: list[str] = []
    for p in paths:
        if any(o in p for o in out_scope):
            continue
        if in_scope and not any(s in p for s in in_scope):
            continue
        kept.append(p)
    dropped = len(paths) - len(kept)
    note = (
        f"scope.json applied: {len(kept)} of {len(paths)} untested path(s) in "
        f"scope, {dropped} dropped"
    )
    return kept, note


# ── review-queue building ──────────────────────────────────────────────────

def _build_review_queue(
    entry_points: list[dict],
    risk_clusters: list[dict],
    untested_paths: list[str],
) -> list[ReviewQueueEntry]:
    """Build and sort the review queue by priority tier."""
    seen: set[str] = set()
    queue: list[ReviewQueueEntry] = []

    # Entry points from attack surface
    for ep in entry_points:
        name = ep["entryPoint"]
        if name in seen:
            continue
        seen.add(name)

        if ep.get("unnamed"):
            # Selector-only entry point — no name to classify, so it stays at
            # the medium default rather than being tiered off hex. (#3221)
            priority = 3
        else:
            priority, _tier = _classify_entry_point(name)
        queue.append(ReviewQueueEntry(
            priority=priority,
            entryPoint=name,
            accessControl=ep.get("accessControl", ""),
        ))

    # Untested paths get elevated priority and an "untested" label. If the path
    # is already queued as an entry point (the common case — a critical entry
    # point that is also untested), elevate/relabel that entry instead of
    # dropping the boost. (#998)
    existing_by_name = {e.entryPoint: e for e in queue}
    for path in untested_paths:
        priority, _ = _classify_entry_point(path)
        priority = max(1, priority - 1)  # boost
        existing = existing_by_name.get(path)
        if existing is not None:
            existing.priority = min(existing.priority, priority)
            existing.accessControl = "untested"
            continue
        seen.add(path)
        entry = ReviewQueueEntry(
            priority=priority,
            entryPoint=path,
            accessControl="untested",
        )
        queue.append(entry)
        existing_by_name[path] = entry

    # Risk-cluster related entries
    for rc in risk_clusters:
        for boundary in rc.get("relatedBoundaries", []):
            if boundary and boundary not in seen:
                seen.add(boundary)
                queue.append(ReviewQueueEntry(
                    priority=2,
                    entryPoint=boundary,
                    accessControl="risk-cluster",
                ))

    queue.sort(key=lambda e: e.priority)
    return queue


def _detect_dos_vectors(
    attack_surface: dict,
    fingerprint: dict,
) -> list[ReviewQueueEntry]:
    """Identify DoS/griefing vectors that warrant dedicated review."""
    entries: list[ReviewQueueEntry] = []
    seen: set[str] = set()

    # Error handling patterns: unchecked external calls that can revert
    for eh in attack_surface.get("errorHandling", []):
        pattern = eh.get("pattern", "")
        for f in eh.get("files", [])[:3]:
            key = f"dos-revert:{f}"
            if key not in seen:
                seen.add(key)
                entries.append(ReviewQueueEntry(
                    priority=1,
                    entryPoint=f"{f} ({pattern})",
                    accessControl="dos-vector",
                ))

    # Lifecycle states with queue/batch processing
    for ls in attack_surface.get("lifecycle", []):
        state = ls.get("state", "").lower()
        if any(kw in state for kw in ("queue", "batch", "process", "settle", "epoch")):
            key = f"dos-lifecycle:{state}"
            if key not in seen:
                seen.add(key)
                entries.append(ReviewQueueEntry(
                    priority=1,
                    entryPoint=f"lifecycle:{ls.get('state', '')}",
                    accessControl="dos-vector",
                ))

    # Encoding risks — malformed calldata DoS
    for er in attack_surface.get("encodingRisks", []):
        pattern = er.get("pattern", "")
        if pattern:
            key = f"dos-encoding:{pattern}"
            if key not in seen:
                seen.add(key)
                entries.append(ReviewQueueEntry(
                    priority=2,
                    entryPoint=f"encoding-risk:{pattern}",
                    accessControl="dos-vector",
                ))

    return entries


# ── solidity-metrics complexity boosting ───────────────────────────────────

def _run_solidity_metrics(
    repo: Path,
    output_dir: Path,
) -> dict[str, int]:
    """Run ``solidity-code-metrics`` and return per-contract complexity scores.

    Returns a dict mapping contract/file name to complexity score.
    Higher score = higher audit priority.
    """
    if not which("solidity-code-metrics"):
        _log("solidity-code-metrics not found, skipping complexity boosting")
        return {}

    source_dirs = ("src", "contracts", "solidity", "protocol")
    source_root = repo
    for d in source_dirs:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            source_root = candidate
            break

    sol_files = list(source_root.rglob("*.sol"))
    if not sol_files:
        return {}

    result = run(
        ["solidity-code-metrics"] + [str(f) for f in sol_files[:50]] + ["--json"],
        cwd=repo,
        timeout=120,
    )
    save_raw(output_dir, "solidity-metrics", result.stdout + result.stderr)

    complexity: dict[str, int] = {}
    if result.stdout.strip():
        try:
            import json
            data = json.loads(result.stdout)
            # Parse metrics JSON — structure varies by version
            if isinstance(data, dict):
                for contract_name, metrics in data.items():
                    if isinstance(metrics, dict):
                        score = metrics.get("complexity", metrics.get("cyclomaticComplexity", 0))
                        if isinstance(score, (int, float)):
                            complexity[contract_name] = int(score)
            elif isinstance(data, list):
                for item in data:
                    if not isinstance(item, dict):
                        continue
                    name = item.get("name", item.get("contract", ""))
                    score = item.get("complexity", item.get("cyclomaticComplexity", 0))
                    if name and isinstance(score, (int, float)):
                        complexity[name] = int(score)
        except (json.JSONDecodeError, KeyError, TypeError):
            _log("failed to parse solidity-code-metrics JSON output")

    _log(f"solidity-metrics: {len(complexity)} contracts with complexity data")
    return complexity


def _best_complexity_match(
    ep_lower: str,
    complexity: dict[str, int],
) -> int | None:
    """Return the complexity score of the contract best matching *ep_lower*.

    An entry point like ``VaultManager.deposit`` substring-matches both
    ``Vault`` and ``VaultManager``.  The old code took whichever key the
    metrics JSON happened to emit first and then broke out of the loop, so a
    prefix-named contract shadowed the real one and the high-complexity
    contract never got boosted — the outcome depended on tool output
    ordering. (#2534)

    Prefer the contract name that *appears in* the entry point, longest
    (most specific) first; only fall back to the reverse containment (a bare
    ``Vault`` entry against a ``VaultManager`` metrics key) when no name is
    contained.  Equal-length names tie-break on the higher score so the
    result never depends on dict order.
    """
    contained: list[tuple[int, int]] = []   # (len(name), score)
    reverse: list[tuple[int, int]] = []
    for contract_name, score in complexity.items():
        cn_lower = contract_name.lower()
        if not cn_lower:
            continue
        if cn_lower in ep_lower:
            contained.append((len(cn_lower), score))
        elif ep_lower in cn_lower:
            reverse.append((len(cn_lower), score))

    candidates = contained or reverse
    if not candidates:
        return None
    return max(candidates)[1]


def _boost_by_complexity(
    queue: list[ReviewQueueEntry],
    complexity: dict[str, int],
) -> list[ReviewQueueEntry]:
    """Boost review queue priorities based on complexity scores."""
    if not complexity:
        return queue

    # Determine high-complexity threshold (top 25%)
    scores = sorted(complexity.values(), reverse=True)
    threshold = scores[len(scores) // 4] if scores else 0

    for entry in queue:
        if entry.priority <= 1:
            continue
        score = _best_complexity_match(entry.entryPoint.lower(), complexity)
        if score is not None and score >= threshold:
            entry.priority = max(1, entry.priority - 1)

    queue.sort(key=lambda e: e.priority)
    return queue


# ── 2.14 / 2.15: one review-priority Score per entry point (#3792, #3798) ───

#: The Score's rungs, lowest first, and the queue priority each maps to.
#: ``low`` shares priority 3 with ``medium``: the queue has three tiers and p4
#: runs it verbatim, so the model orders within a tier rather than adding one.
REVIEW_PRIORITY_LEVELS: tuple[str, ...] = ("low", "medium", "high", "critical")
_LEVEL_PRIORITY: dict[str, int] = {"low": 3, "medium": 3, "high": 2, "critical": 1}

REVIEW_PRIORITY = Score(
    "How urgently should an auditor review this function for a vulnerability "
    "that loses or locks funds or takes control, given its body, what it can "
    "reach, and the drivers listed (untested, denial-of-service exposure, "
    "complexity)? A pure view or preview function that moves nothing is low.",
    REVIEW_PRIORITY_LEVELS,
)


def entry_state(
    repo: Path | None,
    located: tuple[str, str],
    entry: ReviewQueueEntry,
    *,
    category: str,
    drivers: dict,
) -> dict:
    """The function body plus the p1 category and the 2.15 drivers."""
    file, name = located
    return function_state(repo, file, name, context={
        "entryPoint": entry.entryPoint, "category": category, "drivers": drivers})


def apply_priority_answers(
    queue: list[ReviewQueueEntry], answers: dict[int, JevAnswer],
) -> list[ReviewQueueEntry]:
    """Re-tier and re-sort the queue by the Score. Pure.

    *answers* maps a queue index to its Score. The keyword tier plus the
    untested / DoS / complexity boosts is kept as ``heuristicValue``: that
    additive stack now only feeds the heuristic, never the model's order.
    Entries the model scored sort by expected level within their tier, and
    every tie falls back to the heuristic position, so the order is total
    and deterministic.
    """
    rank: dict[int, float] = {}
    for i, ans in answers.items():
        entry = queue[i]
        label = REVIEW_PRIORITY_LEVELS[min(ans.level(), len(REVIEW_PRIORITY_LEVELS) - 1)]
        entry.jev["priority"] = stamp(ans, entry.priority, level=label)
        entry.priority = _LEVEL_PRIORITY[label]
        rank[i] = ans.normalized()
    order = sorted(range(len(queue)),
                   key=lambda i: (queue[i].priority, -rank.get(i, -1.0), i))
    return [queue[i] for i in order]


def _ask_priorities(
    repo: Path,
    queue: list[ReviewQueueEntry],
    *,
    fingerprint: dict,
    untested: list[str],
    complexity: dict[str, int],
    output_dir: Path | None,
) -> list[ReviewQueueEntry]:
    """Ask one Score per locatable entry point. The shell.

    An entry point whose name resolves to exactly one function body is asked
    about; a risk-cluster boundary, a DoS vector or a selector-only entry
    has no body and keeps its heuristic tier.
    """
    with session(output_dir) as js:
        if not js.enabled or not queue:
            return queue
        index = FunctionIndex(repo)
        category = str(fingerprint.get("category") or "")
        untested_set = set(untested)
        # A DoS vector is queued as "<file> (<pattern>)"; its file is the
        # hotspot a function in it inherits as a driver.
        dos_files = {e.entryPoint.split(" (")[0] for e in queue
                     if e.accessControl == "dos-vector"}
        work: list[tuple[int, dict]] = []
        for i, e in enumerate(queue):
            if e.accessControl in ("risk-cluster", "dos-vector"):
                continue
            located = index.locate(e.entryPoint)
            if located is None:
                continue
            drivers = {
                "untested": e.entryPoint in untested_set or e.accessControl == "untested",
                "dosHotspot": located[0] in dos_files,
                "complexity": _best_complexity_match(e.entryPoint.lower(), complexity),
            }
            st = entry_state(repo, located, e, category=category, drivers=drivers)
            if not st.get("skippedReason"):
                work.append((i, st))
        results = js.ask_many(
            [(st, {"priority": REVIEW_PRIORITY}) for _, st in work],
            consumers=[f"p2_threat_modeling/threat-model.json#reviewQueue"
                       f"[{queue[i].entryPoint}].priority" for i, _ in work],
        )
        answers = {i: ans for (i, _), res in zip(work, results, strict=True)
                   if (ans := res.get("priority")) is not None}
    return apply_priority_answers(queue, answers) if answers else queue


# ── trace-spec generation ──────────────────────────────────────────────────

_FLOW_TEMPLATES: dict[str, dict] = {
    "deposit": {
        "flow": "deposit",
        "auth": "permissionless",
        "calls": ["token.transferFrom()", "_mint()"],
        "stateChanges": ["totalSupply += shares", "balanceOf[receiver] += shares"],
        "risks": ["rounding on share calculation", "fee-on-transfer token", "reentrancy via callback"],
    },
    "withdraw": {
        "flow": "withdraw",
        "auth": "owner or approved",
        "calls": ["_burn()", "token.transfer()"],
        "stateChanges": ["totalSupply -= shares", "balanceOf[owner] -= shares"],
        "risks": ["rounding direction", "withdrawal blocked", "insufficient liquidity"],
    },
    "redeem": {
        "flow": "redeem",
        "auth": "owner or approved",
        "calls": ["_burn()", "token.transfer()"],
        "stateChanges": ["totalSupply -= shares", "balanceOf[owner] -= shares"],
        "risks": ["share price manipulation", "rounding direction"],
    },
    "borrow": {
        "flow": "borrow",
        "auth": "collateralised caller",
        "calls": ["_accrueInterest()", "token.transfer()"],
        "stateChanges": ["totalBorrow += amount", "userBorrow[user] += amount"],
        "risks": ["interest not accrued before borrow", "undercollateralised borrow"],
    },
    "repay": {
        "flow": "repay",
        "auth": "permissionless",
        "calls": ["_accrueInterest()", "token.transferFrom()"],
        "stateChanges": ["totalBorrow -= amount", "userBorrow[user] -= amount"],
        "risks": ["repay more than owed", "dust debt remaining"],
    },
    "liquidate": {
        "flow": "liquidation",
        "auth": "permissionless (when unhealthy)",
        "calls": ["_accrueInterest()", "_checkHealth()", "token.transfer()"],
        "stateChanges": ["borrower debt reduced", "liquidator receives collateral + bonus"],
        "risks": ["healthy position liquidated", "unbounded liquidation bonus", "bad debt socialisation"],
    },
    "claim": {
        "flow": "reward claim",
        "auth": "reward recipient",
        "calls": ["_updateRewards()", "token.transfer()"],
        "stateChanges": ["rewardIndex updated", "userRewards[user] = 0"],
        "risks": ["double claim", "claim before accrual", "reward index overflow"],
    },
    "upgrade": {
        "flow": "upgrade",
        "auth": "admin / governance",
        "calls": ["proxy.upgradeTo()", "initializer()"],
        "stateChanges": ["implementation address changed"],
        "risks": ["storage collision", "re-initialisation", "zero address implementation"],
    },
    "sweep": {
        "flow": "emergency sweep",
        "auth": "admin / owner",
        "calls": ["token.transfer()"],
        "stateChanges": ["contract balance reduced"],
        "risks": ["sweep steals user funds", "sweep of wrong token"],
    },
}


def _generate_trace_specs(
    entry_points: list[dict],
    actors: dict,
) -> list[TraceSpec]:
    """Generate trace specs from entry points using templates."""
    specs: list[TraceSpec] = []
    seen_flows: set[str] = set()

    for ep in entry_points:
        name = ep["entryPoint"]
        name_lower = name.lower().replace("_", "")

        for flow_key, template in _FLOW_TEMPLATES.items():
            if flow_key in name_lower and flow_key not in seen_flows:
                seen_flows.add(flow_key)
                specs.append(TraceSpec(
                    flow=template["flow"],
                    entry=name,
                    auth=template["auth"],
                    calls=list(template["calls"]),
                    stateChanges=list(template["stateChanges"]),
                    risks=list(template["risks"]),
                ))

    return specs


# ── orchestrator ────────────────────────────────────────────────────────────

def run_review_planning(
    repo: Path,
    fingerprint: dict,
    actors: dict,
    attack_surface: dict,
    existing_tm: dict,
    *,
    scope: dict | None = None,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ThreatModel:
    """Phase 2.2 — review planning and prioritization.

    Returns a :class:`ThreatModel` with ``reviewQueue`` and
    ``traceSpecs`` populated.  Other fields preserved from *existing_tm*.

    *scope* (the p0 ``scope.json``) narrows the untested paths that become queue
    entries to the engagement's ``inScope``/``outOfScope`` lists; the applied
    filter is recorded in ``notes``, matching ``surface_sweep``. (#3301)
    """
    _log("starting review planning and prioritization")

    entry_points = _extract_entry_points(attack_surface, fingerprint)
    untested, scope_note = _scope_filter_paths(
        _extract_untested_paths(attack_surface), scope,
    )
    if scope_note:
        _log(scope_note)
    risk_clusters = existing_tm.get("riskClusters", [])

    _log(f"entry points: {len(entry_points)}, untested paths: {len(untested)}")

    review_queue = _build_review_queue(entry_points, risk_clusters, untested)

    # DoS/griefing vector injection
    dos_entries = _detect_dos_vectors(attack_surface, fingerprint)
    if dos_entries:
        _log(f"dos/griefing vectors: {len(dos_entries)}")
        # Merge — avoid duplicates by entry point
        existing_eps = {e.entryPoint for e in review_queue}
        for de in dos_entries:
            if de.entryPoint not in existing_eps:
                review_queue.append(de)
                existing_eps.add(de.entryPoint)
        review_queue.sort(key=lambda e: e.priority)

    trace_specs = _generate_trace_specs(entry_points, actors)

    # Complexity-driven prioritisation
    complexity: dict[str, int] = {}
    if not skip_tools:
        tool_dir = output_dir / "review-tools" if output_dir else repo / "review-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)
        complexity = _run_solidity_metrics(repo, tool_dir)
        review_queue = _boost_by_complexity(review_queue, complexity)

    # 2.14 / 2.15: one Score per entry point over its body and the drivers
    # above replaces the keyword tier plus boost stack for ordering. (#3792)
    review_queue = _ask_priorities(
        repo, review_queue, fingerprint=fingerprint, untested=untested,
        complexity=complexity, output_dir=output_dir)

    _log(f"review queue: {len(review_queue)} entries, traces: {len(trace_specs)}")

    result = ThreatModel(
        reviewQueue=review_queue,
        traceSpecs=trace_specs,
    )

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "externalStateDependencies",
                     "riskClusters", "topBugClasses",
                     "flowSpecs", "specDriftFindings", "privilegeMatrix",
                     "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    # Record the scope filter *after* the existing-notes restore above, or the
    # preserved value would overwrite it and a scoped run would look unscoped.
    if scope_note:
        result.notes = f"{result.notes}; {scope_note}" if result.notes else scope_note

    lines = [
        "=== Phase 2.2: Review Planning and Prioritization ===",
        "",
        f"Total entry points: {len(entry_points)}",
        f"Untested paths: {len(untested)}",
        f"Review queue: {len(review_queue)}",
        f"Trace specs: {len(trace_specs)}",
        "",
        "--- Review Queue (top 20) ---",
    ]
    for rq in review_queue[:20]:
        lines.append(f"  P{rq.priority}: {rq.entryPoint} [{rq.accessControl}]")
    lines.append("")
    lines.append("--- Trace Specs ---")
    for ts in trace_specs:
        lines.append(f"  {ts.flow} @ {ts.entry} (auth: {ts.auth})")
        lines.append(f"    risks: {', '.join(ts.risks[:3])}")
    save_raw(output_dir, "review-planning", "\n".join(lines))

    _log("done")
    return result
