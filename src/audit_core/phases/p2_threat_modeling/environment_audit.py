"""
Phase 2.1.3 — Environment and Assumption Audit

Checks what the code silently assumes about token behaviour, oracle
freshness, sequencing, governance honesty, bridge guarantees, etc.

→ populates ``threat-model.json  environmentAssumptions[]``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import EnvironmentAssumption, ExternalStateDependency, ThreatModel
from audit_core.runner import log, save_raw, which

PHASE = "2.1.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── weird-erc20 token behaviour checklist ─────────────────────────────────

_WEIRD_ERC20_BEHAVIOURS: list[tuple[str, str, str]] = [
    # (behaviour, assumption, breakage consequence)
    (
        "fee-on-transfer",
        "ERC-20 tokens do not charge fee on transfer",
        "Accounting mismatch — actual received ≠ amount sent",
    ),
    (
        "rebasing",
        "ERC-20 token balances do not change between transactions",
        "Phantom gains or losses in protocol accounting",
    ),
    (
        "multiple-entry-points",
        "Each ERC-20 token has a single contract address",
        "Same token reachable via different addresses causes double-counting",
    ),
    (
        "missing-return-values",
        "ERC-20 transfer() and approve() return bool",
        "Unchecked return value causes silent transfer failure",
    ),
    (
        "upgradeable",
        "ERC-20 token behaviour is immutable",
        "Token upgrade changes transfer semantics post-deployment",
    ),
    (
        "pausable",
        "ERC-20 transfers cannot be paused by token admin",
        "Paused token blocks protocol withdrawals",
    ),
    (
        "blocklist",
        "ERC-20 transfers are not subject to address blocklisting",
        "Blocklisted address cannot withdraw deposited funds",
    ),
    (
        "flash-mintable",
        "ERC-20 totalSupply does not spike within a transaction",
        "Flash-minted supply manipulates share price or governance votes",
    ),
    (
        "low-decimals",
        "ERC-20 token uses 18 or standard decimals",
        "Low-decimal (0-6) token causes rounding issues and precision loss",
    ),
    (
        "high-decimals",
        "ERC-20 token decimals do not exceed 18",
        "High-decimal (24-36+) token causes overflow in multiplication",
    ),
    (
        "revert-on-zero",
        "ERC-20 transfer(0) does not revert",
        "Zero-amount transfer reverts blocking batch operations",
    ),
    (
        "revert-on-large-approval",
        "ERC-20 approve(type(uint256).max) does not revert",
        "Max approval pattern fails breaking infinite-approval workflows",
    ),
]


def _assumptions_from_weird_erc20(fingerprint: dict) -> list[EnvironmentAssumption]:
    """Generate assumptions from weird-erc20 checklist when tokens are detected."""
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]
    has_erc20 = any("20" in e for e in erc_lower)

    if not has_erc20:
        return results

    for behaviour, assumption, consequence in _WEIRD_ERC20_BEHAVIOURS:
        results.append(EnvironmentAssumption(
            assumption=assumption,
            enforcedInCode=False,
            breakageConsequence=consequence,
        ))

    return results


def _run_erc20_verifier(
    repo: Path,
    output_dir: Path,
    fingerprint: dict,
) -> list[EnvironmentAssumption]:
    """Run ``erc20-verifier`` if available and tokens detected."""
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]
    has_erc20 = any("20" in e for e in erc_lower)

    if not has_erc20:
        return results

    if not which("erc20-verifier"):
        _log("erc20-verifier not found, adding default conformance assumptions")
        results.append(EnvironmentAssumption(
            assumption="External ERC-20 tokens conform to the ERC-20 standard",
            enforcedInCode=False,
            breakageConsequence="Non-conformant token breaks transfer/approval logic",
        ))
        return results

    from audit_core.runner import run as _run  # noqa: avoid shadowing

    source_root = _find_source_root(repo)
    sol_files = list(source_root.rglob("*.sol"))
    token_files = [f for f in sol_files if any(
        kw in f.name.lower() for kw in ("token", "erc20")
    )]

    if not token_files:
        return results

    for tf in token_files[:5]:
        result = _run(
            ["erc20-verifier", "--contract", str(tf)],
            cwd=repo,
            timeout=60,
        )
        save_raw(output_dir, f"erc20-verifier-{tf.stem}", result.stdout + result.stderr)
        if "non-conformant" in result.stdout.lower() or "fail" in result.stdout.lower():
            results.append(EnvironmentAssumption(
                assumption=f"Token {tf.name} may not fully conform to ERC-20",
                enforcedInCode=False,
                breakageConsequence="Non-conformant token behaviour causes transfer/approval failures",
            ))

    return results


def _find_source_root(repo: Path) -> Path:
    for d in ("src", "contracts", "solidity", "protocol"):
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            return candidate
    return repo


# ── assumption-extraction heuristics ───────────────────────────────────────

def _assumptions_from_fingerprint(fingerprint: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    ercs = fingerprint.get("ercsDetected", [])
    erc_lower = [e.lower() for e in ercs]

    # Token behaviour assumptions
    if any("20" in e for e in erc_lower):
        results.append(EnvironmentAssumption(
            assumption="ERC-20 tokens have standard transfer behaviour (no fee-on-transfer, no rebasing)",
            enforcedInCode=False,
            breakageConsequence="Accounting mismatch — actual balance differs from expected",
        ))

    if any("777" in e or "1363" in e for e in erc_lower):
        results.append(EnvironmentAssumption(
            assumption="Token callbacks (ERC-777/1363) do not re-enter protocol state",
            enforcedInCode=False,
            breakageConsequence="Reentrancy — state corruption before settlement",
        ))

    if any("4626" in e for e in erc_lower):
        results.append(EnvironmentAssumption(
            assumption="ERC-4626 share price is resistant to donation/inflation attacks",
            enforcedInCode=False,
            breakageConsequence="First-depositor attack or share price manipulation",
        ))

    # Compiler/optimiser assumptions
    compiler = fingerprint.get("compiler", {})
    if compiler.get("optimizer", {}).get("enabled"):
        results.append(EnvironmentAssumption(
            assumption="Compiler optimiser does not remove safety-critical checks",
            enforcedInCode=False,
            breakageConsequence="Optimised-out checks lead to bypasses",
        ))

    if compiler.get("viaIR") or fingerprint.get("viaIR"):
        results.append(EnvironmentAssumption(
            assumption="via-IR pipeline produces equivalent code to legacy pipeline",
            enforcedInCode=False,
            breakageConsequence="IR codegen bugs introduce subtle differences",
        ))

    # Upgrade assumptions
    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    if upgrade_model and upgrade_model != "none":
        results.append(EnvironmentAssumption(
            assumption="Storage layout is compatible across upgrade",
            enforcedInCode=False,
            breakageConsequence="Storage collision corrupts state",
        ))
        results.append(EnvironmentAssumption(
            assumption="Initialiser cannot be re-called after upgrade",
            enforcedInCode=False,
            breakageConsequence="State re-initialisation resets critical variables",
        ))

    # Assembly
    if fingerprint.get("assemblyUsed"):
        results.append(EnvironmentAssumption(
            assumption="Inline assembly operates within expected memory/stack bounds",
            enforcedInCode=False,
            breakageConsequence="Memory corruption or incorrect return data",
        ))

    return results


def _assumptions_from_attack_surface(attack_surface: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    # Timing dependencies
    for td in attack_surface.get("timingDeps", []):
        pattern = td.get("pattern", "")
        if "block.timestamp" in pattern.lower() or "timestamp" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="block.timestamp is accurate within acceptable bounds",
                enforcedInCode=False,
                breakageConsequence="Timestamp manipulation opens deadline/expiry exploits",
            ))
        if "block.number" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="Block production rate is stable and predictable",
                enforcedInCode=False,
                breakageConsequence="Block-time-dependent logic misbehaves on chains with variable block times",
            ))

    # Encoding risks
    for er in attack_surface.get("encodingRisks", []):
        pattern = er.get("pattern", "")
        if "abi.decode" in pattern.lower() or "abi.encode" in pattern.lower():
            results.append(EnvironmentAssumption(
                assumption="ABI-encoded calldata matches expected schema",
                enforcedInCode=False,
                breakageConsequence="Malformed calldata passes validation and corrupts state",
            ))

    # Dependencies
    for dep in attack_surface.get("dependencies", []):
        dep_name = dep.get("name", "")
        if dep_name:
            results.append(EnvironmentAssumption(
                assumption=f"External dependency '{dep_name}' behaves as expected and remains available",
                enforcedInCode=False,
                breakageConsequence=f"Dependency failure cascades into protocol failure",
            ))

    # Async boundaries
    for ab in attack_surface.get("asyncBoundaries", []):
        pattern = ab.get("pattern", "")
        if pattern:
            results.append(EnvironmentAssumption(
                assumption=f"Async boundary '{pattern}' settles in the expected order",
                enforcedInCode=False,
                breakageConsequence="Out-of-order settlement leads to state inconsistency",
            ))

    return results


def _assumptions_from_value_flow(value_flow: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    token = value_flow.get("tokenSurface", {})
    if token.get("feeOnTransfer"):
        results.append(EnvironmentAssumption(
            assumption="Fee-on-transfer tokens are handled — actual received ≠ amount sent",
            enforcedInCode=False,
            breakageConsequence="Balance discrepancy leads to insolvency or stuck funds",
        ))

    if token.get("rebasing"):
        results.append(EnvironmentAssumption(
            assumption="Rebasing token balance changes between transactions are accounted for",
            enforcedInCode=False,
            breakageConsequence="Phantom gains or losses in protocol accounting",
        ))

    if token.get("nativeEth"):
        results.append(EnvironmentAssumption(
            assumption="Native ETH handling accounts for selfdestruct/force-send edge cases",
            enforcedInCode=False,
            breakageConsequence="Unexpected ETH balance breaks accounting invariants",
        ))

    mev = value_flow.get("mevExposure", {})
    if mev.get("sequencerRisk"):
        results.append(EnvironmentAssumption(
            assumption="L2 sequencer is available and operating honestly",
            enforcedInCode=False,
            breakageConsequence="Sequencer downtime or reordering breaks time-sensitive operations",
        ))

    slippage = mev.get("slippageProtection", "")
    if slippage:
        results.append(EnvironmentAssumption(
            assumption=f"Slippage protection ({slippage}) is sufficient against MEV",
            enforcedInCode=False,
            breakageConsequence="Sandwich attacks extract value from swaps",
        ))

    return results


def _assumptions_from_actors(actors: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        trust = (actor.get("trustLevel") or "").lower()
        powers = actor.get("powers", [])

        if trust in ("trusted", "admin") and powers:
            results.append(EnvironmentAssumption(
                assumption=f"Privileged actor '{name}' acts honestly and does not abuse powers: {', '.join(powers[:5])}",
                enforcedInCode=False,
                breakageConsequence=f"Malicious {name} can abuse {', '.join(powers[:3])}",
            ))

    auth_model = actors.get("authModel", "")
    if "signature" in auth_model.lower() or "permit" in auth_model.lower():
        results.append(EnvironmentAssumption(
            assumption="Signatures include domain separator, deadline, and nonce to prevent replay",
            enforcedInCode=False,
            breakageConsequence="Signature replay across chains or past expiry",
        ))

    return results


def _assumptions_from_scope(scope: dict) -> list[EnvironmentAssumption]:
    results: list[EnvironmentAssumption] = []

    chains = scope.get("chains", [])
    if len(chains) > 1:
        results.append(EnvironmentAssumption(
            assumption="Cross-chain message delivery is reliable and ordered",
            enforcedInCode=False,
            breakageConsequence="Out-of-order or dropped messages corrupt cross-chain state",
        ))

    for chain in chains:
        chain_name = chain.get("name", chain.get("chainId", ""))
        if chain_name:
            results.append(EnvironmentAssumption(
                assumption=f"Chain '{chain_name}' EVM behaviour matches Ethereum mainnet",
                enforcedInCode=False,
                breakageConsequence=f"Chain-specific quirks (gas, precompiles, opcodes) cause unexpected behaviour",
            ))

    return results


def _assumptions_from_chain_checks(fingerprint: dict) -> list[EnvironmentAssumption]:
    """Generate assumptions from Phase 1 chainChecks and transient storage signals."""
    results: list[EnvironmentAssumption] = []

    cc = fingerprint.get("chainChecks", {})
    if cc:
        if cc.get("push0Risk"):
            results.append(EnvironmentAssumption(
                assumption="Target chain supports PUSH0 opcode (EIP-3855)",
                enforcedInCode=False,
                breakageConsequence="Deployment fails or runtime revert on chains without PUSH0 support",
            ))
        for risk in cc.get("gasModelRisks", []):
            results.append(EnvironmentAssumption(
                assumption=f"Gas model assumption: {risk}",
                enforcedInCode=False,
                breakageConsequence="Gas-dependent logic misbehaves on chains with different gas pricing",
            ))
        if len(cc.get("targetChains", [])) > 1:
            results.append(EnvironmentAssumption(
                assumption="All target chains have identical EVM opcode behaviour",
                enforcedInCode=False,
                breakageConsequence="Chain-specific opcode differences cause unexpected behaviour",
            ))

    # Transient storage (EIP-1153)
    unusual = fingerprint.get("unusualPatterns", [])
    if any("tload" in p.lower() or "tstore" in p.lower() or "transient" in p.lower()
           for p in unusual):
        results.append(EnvironmentAssumption(
            assumption="Transient storage (EIP-1153) clears at transaction end and is not shared across calls",
            enforcedInCode=False,
            breakageConsequence="Transient state persists within sub-calls enabling cross-function reentrancy via transient slots",
        ))
        results.append(EnvironmentAssumption(
            assumption="try/catch blocks do not clear transient storage on revert",
            enforcedInCode=False,
            breakageConsequence="Reverted sub-call leaves stale transient data observable by caller",
        ))

    # CREATE2 / metamorphic
    if any("create2" in p.lower() or "metamorphic" in p.lower() for p in unusual):
        results.append(EnvironmentAssumption(
            assumption="Code at CREATE2-deployed address is immutable after deployment",
            enforcedInCode=False,
            breakageConsequence="SELFDESTRUCT + CREATE2 redeployment replaces contract code at trusted address",
        ))

    return results


# ── external state dependency scanning ─────────────────────────────────────

_EXT_CALL_RE = re.compile(r"(\b\w+)\.(\w+)\s*\(")

_DEPENDENCY_METHODS: dict[str, str] = {
    # price-feed
    "latestAnswer": "price-feed",
    "latestRoundData": "price-feed",
    "getPrice": "price-feed",
    "latestPrice": "price-feed",
    "getRoundData": "price-feed",
    # reserve-query
    "getReserves": "reserve-query",
    "slot0": "reserve-query",
    "observe": "reserve-query",
    "getAmountOut": "reserve-query",
    "getAmountsOut": "reserve-query",
    # vault-state
    "totalAssets": "vault-state",
    "convertToAssets": "vault-state",
    "convertToShares": "vault-state",
    "pricePerShare": "vault-state",
    "exchangeRate": "vault-state",
    "exchangeRateCurrent": "vault-state",
    "exchangeRateStored": "vault-state",
    # balance-check
    "balanceOf": "balance-check",
    # registry-lookup
    "getAddress": "registry-lookup",
    "getPool": "registry-lookup",
    "getVault": "registry-lookup",
}

_IN_TX_MANIPULABLE: frozenset[str] = frozenset({
    "latestAnswer", "latestRoundData", "getPrice", "latestPrice",
    "getRoundData",
    "getReserves", "slot0", "observe", "getAmountOut", "getAmountsOut",
    "totalAssets", "convertToAssets", "convertToShares",
    "pricePerShare", "exchangeRate", "exchangeRateCurrent",
    "exchangeRateStored",
    "balanceOf",
})

_HIGH_RISK_METHODS: frozenset[str] = frozenset({
    "latestAnswer", "latestRoundData", "getPrice", "latestPrice",
    "getRoundData",
    "getReserves", "slot0",
})

_VALIDATION_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"\bupdatedAt\b"),
    re.compile(r"\broundId\b"),
    re.compile(r"\bansweredInRound\b"),
    re.compile(r"\bstale\b", re.IGNORECASE),
    re.compile(r"\btwap\b", re.IGNORECASE),
    re.compile(r"\bobserve\b"),
    re.compile(r"\bheartbeat\b", re.IGNORECASE),
    re.compile(r"\bmaxDelay\b"),
    re.compile(r"\bmaxAge\b"),
    re.compile(r"\brequire\s*\(\s*block\.timestamp\b"),
]

_RISK_NOTES: dict[str, str] = {
    "price-feed": "spot price — flash-loan manipulable if single source, no staleness check",
    "reserve-query": "pool reserves — sandwichable, should not be used for pricing",
    "vault-state": "vault share price — donation-attackable, needs time-weighted protection",
    "balance-check": "raw balance — force-send ETH / airdrop can inflate, avoid for accounting invariants",
    "registry-lookup": "registry address — governance-mutable, verify returned address is a contract",
}


def _extract_function_name(lines: list[str], line_idx: int) -> str:
    """Walk backwards from *line_idx* to find the enclosing ``function`` declaration."""
    for i in range(line_idx, -1, -1):
        m = re.match(r"\s*function\s+(\w+\s*\([^)]*\))", lines[i])
        if m:
            return m.group(1)
    return "<unknown>"


def _has_validation(lines: list[str], line_idx: int) -> bool:
    """Check whether any validation pattern appears near the call site (±15 lines)."""
    start = max(0, line_idx - 15)
    end = min(len(lines), line_idx + 16)
    window = "\n".join(lines[start:end])
    return any(p.search(window) for p in _VALIDATION_PATTERNS)


def _classify_risk(method: str, validated: bool) -> str:
    if validated:
        return "low"
    if method in _HIGH_RISK_METHODS:
        return "critical"
    return "high"


def _scan_external_state_dependencies(
    repo: Path,
    scope: dict,
) -> list[ExternalStateDependency]:
    """Scan Solidity sources for external view/pure calls that match dependency patterns."""
    source_root = _find_source_root(repo)
    sol_files = sorted(source_root.rglob("*.sol"))

    # Filter to scope if provided
    scope_files = scope.get("files", [])
    if scope_files:
        scope_set = {f.lower() for f in scope_files}
        sol_files = [
            f for f in sol_files
            if any(s in str(f).lower() for s in scope_set)
        ]

    results: list[ExternalStateDependency] = []
    seen: set[tuple[str, str, str]] = set()

    for sol_file in sol_files:
        try:
            content = sol_file.read_text(errors="replace")
        except OSError:
            continue

        rel = str(sol_file.relative_to(repo))
        lines = content.splitlines()

        for line_idx, line in enumerate(lines):
            # Skip comments
            stripped = line.lstrip()
            if stripped.startswith("//") or stripped.startswith("*"):
                continue

            for m in _EXT_CALL_RE.finditer(line):
                receiver = m.group(1)
                method = m.group(2)

                dep_type = _DEPENDENCY_METHODS.get(method)
                if dep_type is None:
                    continue

                # Skip self-calls (this, super, internal type names starting lowercase)
                if receiver in ("this", "super"):
                    continue

                func_name = _extract_function_name(lines, line_idx)
                call_str = f"{receiver}.{method}()"

                key = (rel, func_name, call_str)
                if key in seen:
                    continue
                seen.add(key)

                validated = _has_validation(lines, line_idx)
                manipulable = method in _IN_TX_MANIPULABLE
                risk = _classify_risk(method, validated)

                note_parts: list[str] = [_RISK_NOTES.get(dep_type, "")]
                if validated:
                    note_parts.append("validation pattern found near call site")
                if not validated and manipulable:
                    note_parts.append("no validation detected")

                results.append(ExternalStateDependency(
                    file=rel,
                    function=func_name,
                    externalCall=call_str,
                    dependencyType=dep_type,
                    inTxManipulable=manipulable,
                    validationFound=validated,
                    risk=risk,
                    note=" — ".join(p for p in note_parts if p),
                ))

    return results


def _dedup_assumptions(
    assumptions: list[EnvironmentAssumption],
) -> list[EnvironmentAssumption]:
    seen: set[str] = set()
    result: list[EnvironmentAssumption] = []
    for a in assumptions:
        if a.assumption not in seen:
            seen.add(a.assumption)
            result.append(a)
    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def run_environment_audit(
    repo: Path,
    fingerprint: dict,
    attack_surface: dict,
    value_flow: dict,
    actors: dict,
    scope: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
) -> ThreatModel:
    """Phase 2.1.3 — environment and assumption audit.

    Returns a :class:`ThreatModel` with ``environmentAssumptions``
    populated.  Other fields preserved from *existing_tm*.
    """
    _log("starting environment and assumption audit")

    assumptions: list[EnvironmentAssumption] = []
    assumptions.extend(_assumptions_from_fingerprint(fingerprint))
    assumptions.extend(_assumptions_from_attack_surface(attack_surface))
    assumptions.extend(_assumptions_from_value_flow(value_flow))
    assumptions.extend(_assumptions_from_actors(actors))
    assumptions.extend(_assumptions_from_scope(scope))
    assumptions.extend(_assumptions_from_chain_checks(fingerprint))

    # Weird-ERC20 checklist
    assumptions.extend(_assumptions_from_weird_erc20(fingerprint))

    # ERC-20 verifier tool
    if not skip_tools:
        tool_dir = output_dir / "env-tools" if output_dir else repo / "env-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)
        assumptions.extend(_run_erc20_verifier(repo, tool_dir, fingerprint))

    assumptions = _dedup_assumptions(assumptions)

    _log(f"identified {len(assumptions)} environment assumptions")

    # External state dependency scan
    ext_deps = _scan_external_state_dependencies(repo, scope)
    _log(f"identified {len(ext_deps)} external state dependencies")

    result = ThreatModel(
        environmentAssumptions=assumptions,
        externalStateDependencies=ext_deps,
    )

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "riskClusters", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.1.3 — Environment and Assumption Audit ===",
        "",
        f"Total assumptions: {len(assumptions)}",
        f"Total external state dependencies: {len(ext_deps)}",
        "",
    ]
    for i, a in enumerate(assumptions, 1):
        enforced = "YES" if a.enforcedInCode else "NO"
        lines.extend([
            f"  {i}. [{enforced}] {a.assumption}",
            f"     Breakage: {a.breakageConsequence}",
        ])
    if ext_deps:
        lines.append("")
        lines.append("--- External State Dependencies ---")
        lines.append("")
        for i, dep in enumerate(ext_deps, 1):
            validated = "YES" if dep.validationFound else "NO"
            lines.extend([
                f"  {i}. [{dep.risk.upper()}] {dep.file}:{dep.function}",
                f"     Call: {dep.externalCall}  Type: {dep.dependencyType}  Validated: {validated}",
                f"     Note: {dep.note}",
            ])
    save_raw(output_dir, "environment-audit", "\n".join(lines))

    _log("done")
    return result
