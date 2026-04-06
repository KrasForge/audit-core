"""
Phase 2.1.3 — Environment and Assumption Audit

Checks what the code silently assumes about token behaviour, oracle
freshness, sequencing, governance honesty, bridge guarantees, etc.

→ populates ``threat-model.json  environmentAssumptions[]``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import EnvironmentAssumption, ThreatModel
from audit_core.runner import log, save_raw

PHASE = "2.1.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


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
    assumptions = _dedup_assumptions(assumptions)

    _log(f"identified {len(assumptions)} environment assumptions")

    result = ThreatModel(environmentAssumptions=assumptions)

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "riskClusters", "topBugClasses", "reviewQueue",
                     "traceSpecs", "flowSpecs", "specDriftFindings",
                     "privilegeMatrix", "hypotheses", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.1.3 — Environment and Assumption Audit ===",
        "",
        f"Total assumptions: {len(assumptions)}",
        "",
    ]
    for i, a in enumerate(assumptions, 1):
        enforced = "YES" if a.enforcedInCode else "NO"
        lines.extend([
            f"  {i}. [{enforced}] {a.assumption}",
            f"     Breakage: {a.breakageConsequence}",
        ])
    save_raw(output_dir, "environment-audit", "\n".join(lines))

    _log("done")
    return result
