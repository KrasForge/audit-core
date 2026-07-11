"""
Phase 2.3 — Spec Reconstruction

Reconstructs flow specifications from code-level artefacts, detects
spec drift across documentation layers, and extracts formal invariants.

→ populates ``threat-model.json  flowSpecs[]``, ``specDriftFindings[]``
→ populates ``invariants.json``
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from audit_core.models import (
    FlowSpec,
    InvariantEntry,
    Invariants,
    SpecDriftFinding,
    ThreatModel,
)
from audit_core.runner import log, run, save_raw, which

PHASE = "2.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


# ── scribble docgen — spec coverage check ──────────────────────────────────

def _run_scribble_docgen(
    repo: Path,
    output_dir: Path,
) -> list[str]:
    """Extract Scribble annotations from source and return annotated flows."""
    if not which("scribble"):
        _log("scribble not found for docgen, skipping")
        return []

    source_dirs = ("src", "contracts", "solidity", "protocol")
    source_root = repo
    for d in source_dirs:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            source_root = candidate
            break

    annotated_flows: list[str] = []
    for sol in source_root.rglob("*.sol"):
        try:
            content = sol.read_text(errors="replace")
            for line in content.splitlines():
                stripped = line.strip()
                if any(tag in stripped for tag in (
                    "#invariant", "#if_succeeds", "#if_updated",
                )):
                    annotated_flows.append(f"{sol.name}: {stripped}")
        except OSError:
            continue

    if annotated_flows:
        result = run(
            ["scribble", "--output-mode", "json"] + [str(f) for f in list(source_root.rglob("*.sol"))[:20]],
            cwd=repo,
            timeout=60,
        )
        save_raw(output_dir, "scribble-docgen", result.stdout + result.stderr)
        _log(f"scribble docgen found {len(annotated_flows)} annotations")
    else:
        _log("no scribble annotations found for docgen")

    return annotated_flows


def _check_scribble_spec_coverage(
    annotated_flows: list[str],
    flow_specs: list[FlowSpec],
) -> list[SpecDriftFinding]:
    """Check if flow specs have matching Scribble annotations."""
    findings: list[SpecDriftFinding] = []

    if not flow_specs:
        return findings

    # Normalise separators on both sides so multiword flows ("reward claim")
    # match annotations regardless of spacing / underscores / camelCase. (#983)
    annotations_norm = " ".join(a.lower() for a in annotated_flows)
    annotations_norm = annotations_norm.replace(" ", "").replace("_", "")

    for fs in flow_specs:
        flow_lower = fs.flow.lower().replace("_", "").replace(" ", "")
        # Check if there's any annotation mentioning this flow
        if flow_lower not in annotations_norm:
            findings.append(SpecDriftFinding(
                layer="scribble annotations vs flow specs",
                expected=f"Scribble annotation for flow '{fs.flow}'",
                actual="No matching Scribble annotation found",
                severity="low",
            ))

    return findings


# ── bulloak BTT — spec completeness check ──────────────────────────────────

def _run_bulloak_check(
    repo: Path,
    output_dir: Path,
) -> list[str]:
    """Run ``bulloak check`` against .tree files and return missing branches."""
    if not which("bulloak"):
        _log("bulloak not found for BTT check, skipping")
        return []

    # Find .tree files
    tree_files = list(repo.rglob("*.tree"))
    tree_files = [
        f for f in tree_files
        if "node_modules" not in f.parts and "lib" not in f.parts
    ]

    if not tree_files:
        _log("no .tree files found for bulloak check")
        return []

    missing_branches: list[str] = []
    result = run(
        ["bulloak", "check"] + [str(f) for f in tree_files],
        cwd=repo,
        timeout=60,
    )
    save_raw(output_dir, "bulloak-check", result.stdout + result.stderr)

    # Parse output for missing branches
    for line in (result.stdout + result.stderr).splitlines():
        stripped = line.strip()
        if stripped and ("missing" in stripped.lower() or "not found" in stripped.lower()):
            missing_branches.append(stripped)

    _log(f"bulloak check: {len(tree_files)} trees, {len(missing_branches)} missing branches")
    return missing_branches


def _check_bulloak_spec_coverage(
    missing_branches: list[str],
    flow_specs: list[FlowSpec],
) -> list[SpecDriftFinding]:
    """Cross-reference bulloak missing branches with flow specs."""
    findings: list[SpecDriftFinding] = []

    for branch in missing_branches:
        findings.append(SpecDriftFinding(
            layer="bulloak BTT vs test implementation",
            expected="Test branch implemented",
            actual=f"Missing: {branch}",
            severity="medium",
        ))

    return findings


# ── flow-spec generation ───────────────────────────────────────────────────

_FLOW_SPECS: dict[str, FlowSpec] = {
    "deposit": FlowSpec(
        flow="deposit",
        preconditions=["amount > 0", "caller has approved vault for amount", "vault is not paused"],
        stateTransitions=["totalSupply += shares", "balanceOf[receiver] += shares", "totalAssets += amount"],
        postconditions=["token.balanceOf(vault) >= totalAssets", "shares minted match preview"],
        events=["Deposit(caller, receiver, assets, shares)"],
        assetMovements=["token: user → vault"],
        actorPermissions=["permissionless"],
        edgeCases=["deposit(0)", "deposit(type(uint256).max)", "fee-on-transfer token", "first depositor"],
    ),
    "withdraw": FlowSpec(
        flow="withdraw",
        preconditions=["assets <= maxWithdraw(owner)", "caller is owner or approved"],
        stateTransitions=["totalSupply -= shares", "balanceOf[owner] -= shares", "totalAssets -= assets"],
        postconditions=["token.balanceOf(vault) >= totalAssets", "shares burned match preview"],
        events=["Withdraw(caller, receiver, owner, assets, shares)"],
        assetMovements=["token: vault → receiver"],
        actorPermissions=["owner or approved spender"],
        edgeCases=["withdraw(0)", "withdraw more than balance", "rounding direction favours vault"],
    ),
    "redeem": FlowSpec(
        flow="redeem",
        preconditions=["shares <= balanceOf[owner]", "caller is owner or approved"],
        stateTransitions=["totalSupply -= shares", "balanceOf[owner] -= shares"],
        postconditions=["assets returned match preview", "vault remains solvent"],
        events=["Withdraw(caller, receiver, owner, assets, shares)"],
        assetMovements=["token: vault → receiver"],
        actorPermissions=["owner or approved spender"],
        edgeCases=["redeem(0)", "redeem all shares", "share price manipulation via donation"],
    ),
    "borrow": FlowSpec(
        flow="borrow",
        preconditions=["borrower has sufficient collateral", "interest is accrued before borrow"],
        stateTransitions=["totalBorrow += amount", "userBorrow[user] += amount"],
        postconditions=["health factor > minimum", "totalBorrow consistent"],
        events=["Borrow(user, amount)"],
        assetMovements=["token: pool → borrower"],
        actorPermissions=["collateralised caller"],
        edgeCases=["borrow max", "borrow 0", "borrow right at health threshold"],
    ),
    "repay": FlowSpec(
        flow="repay",
        preconditions=["amount > 0", "borrower has outstanding debt"],
        stateTransitions=["totalBorrow -= amount", "userBorrow[user] -= amount"],
        postconditions=["userBorrow >= 0", "no dust debt remains or dust is forgiven"],
        events=["Repay(user, amount)"],
        assetMovements=["token: repayer → pool"],
        actorPermissions=["permissionless (anyone can repay)"],
        edgeCases=["repay more than owed", "repay exact dust amount", "interest accrual timing"],
    ),
    "liquidation": FlowSpec(
        flow="liquidation",
        preconditions=["position health factor < threshold", "interest is accrued"],
        stateTransitions=["borrower debt reduced", "collateral transferred with bonus"],
        postconditions=["health factor improved or position closed", "bonus bounded"],
        events=["Liquidation(liquidator, borrower, amount, collateral)"],
        assetMovements=["collateral: borrower → liquidator", "repayment: liquidator → pool"],
        actorPermissions=["permissionless when position is unhealthy"],
        edgeCases=["liquidate healthy position", "100% liquidation", "bad debt socialisation"],
    ),
    "reward_claim": FlowSpec(
        flow="reward claim",
        preconditions=["user has accrued rewards", "reward index is current"],
        stateTransitions=["userRewards[user] = 0", "rewardIndex updated"],
        postconditions=["no double-claim possible", "reward token balance consistent"],
        events=["RewardClaimed(user, amount)"],
        assetMovements=["reward token: distributor → user"],
        actorPermissions=["reward recipient"],
        edgeCases=["claim with zero accrued", "claim before any epoch", "reward index overflow"],
    ),
    "upgrade": FlowSpec(
        flow="upgrade",
        preconditions=["caller is upgrade admin", "timelock delay passed (if applicable)"],
        stateTransitions=["implementation address changed"],
        postconditions=["storage layout compatible", "initialiser not re-callable"],
        events=["Upgraded(implementation)"],
        assetMovements=[],
        actorPermissions=["admin / governance / proxy admin"],
        edgeCases=["upgrade to zero address", "storage collision", "initialiser re-entry"],
    ),
    "governance_execute": FlowSpec(
        flow="governance execute",
        preconditions=["proposal passed", "timelock delay elapsed", "not expired"],
        stateTransitions=["proposal marked executed", "target contract state changed"],
        postconditions=["proposal cannot be executed again"],
        events=["ProposalExecuted(proposalId)"],
        assetMovements=[],
        actorPermissions=["executor role (often permissionless after timelock)"],
        edgeCases=["execute before timelock", "execute expired proposal", "execute twice"],
    ),
    "bridge_receive": FlowSpec(
        flow="bridge receive",
        preconditions=["message source is valid", "message has not been processed"],
        stateTransitions=["message marked processed", "target state updated"],
        postconditions=["message cannot be replayed", "source chain verified"],
        events=["MessageReceived(source, sender, data)"],
        assetMovements=["bridged token: bridge → recipient"],
        actorPermissions=["bridge relayer or permissionless"],
        edgeCases=["replay attack", "message ordering", "gas limit on destination"],
    ),
    "emergency_pause": FlowSpec(
        flow="emergency pause",
        preconditions=["caller has pauser role"],
        stateTransitions=["paused = true"],
        postconditions=["deposit/withdraw/borrow blocked", "emergency functions still available"],
        events=["Paused(account)"],
        assetMovements=[],
        actorPermissions=["pauser / guardian / multisig"],
        edgeCases=["pause griefing", "cannot unpause", "partial vs full pause"],
    ),
    "flash_loan": FlowSpec(
        flow="flash loan",
        preconditions=["pool has sufficient liquidity", "borrower implements callback interface"],
        stateTransitions=["pool balance reduced then restored", "fee accrued"],
        postconditions=["pool balance >= pre-loan balance + fee", "no state manipulated by borrower persists incorrectly"],
        events=["FlashLoan(borrower, token, amount, fee)"],
        assetMovements=["token: pool → borrower → pool + fee"],
        actorPermissions=["permissionless"],
        edgeCases=[
            "borrow entire pool", "zero-fee flash loan", "reentrancy during callback",
            "manipulate oracle/price during callback", "manipulate governance votes during callback",
            "flash-mint token supply spike",
        ],
    ),
}


def _match_flow_specs(
    entry_points: list[str],
    category: str,
) -> list[FlowSpec]:
    """Match entry points against known flow-spec templates."""
    matched: list[FlowSpec] = []
    seen: set[str] = set()

    for ep in entry_points:
        ep_lower = ep.lower().replace("_", "")
        for flow_key, spec in _FLOW_SPECS.items():
            if flow_key in seen:
                continue
            key_stripped = flow_key.replace("_", "")
            # Match the full key (e.g. governanceExecute) OR its terminal action
            # verb as a fragment, so multiword flow keys (reward_claim,
            # governance_execute, emergency_pause) match simple verb function
            # names (claim / execute / pause). (#980)
            action = flow_key.rsplit("_", 1)[-1]
            if key_stripped in ep_lower or (len(action) >= 4 and action in ep_lower):
                seen.add(flow_key)
                matched.append(FlowSpec(
                    flow=spec.flow,
                    preconditions=list(spec.preconditions),
                    stateTransitions=list(spec.stateTransitions),
                    postconditions=list(spec.postconditions),
                    events=list(spec.events),
                    assetMovements=list(spec.assetMovements),
                    actorPermissions=list(spec.actorPermissions),
                    edgeCases=list(spec.edgeCases),
                ))

    # Category-driven defaults
    cat_lower = category.lower()
    if "vault" in cat_lower or "4626" in cat_lower:
        for key in ("deposit", "withdraw", "redeem"):
            if key not in seen:
                seen.add(key)
                matched.append(_FLOW_SPECS[key])
    if "lending" in cat_lower:
        for key in ("borrow", "repay", "liquidation"):
            if key not in seen:
                seen.add(key)
                matched.append(_FLOW_SPECS[key])
    if "bridge" in cat_lower:
        if "bridge_receive" not in seen:
            matched.append(_FLOW_SPECS["bridge_receive"])

    return matched


# ── Soroban flow-spec generation ───────────────────────────────────────────

_SOROBAN_FLOW_SPECS: dict[str, FlowSpec] = {
    "transfer": FlowSpec(
        flow="transfer",
        preconditions=["require_auth(&from)", "amount > 0", "from balance >= amount"],
        stateTransitions=["balance[from] -= amount", "balance[to] += amount"],
        postconditions=["total supply unchanged", "no negative balances"],
        events=["transfer event emitted"],
        assetMovements=["token: from → to"],
        actorPermissions=["from (authorised via require_auth)"],
        edgeCases=["transfer(0)", "transfer to self", "transfer entire balance", "expired auth"],
    ),
    "mint": FlowSpec(
        flow="mint",
        preconditions=["require_auth(&admin)", "amount > 0"],
        stateTransitions=["balance[to] += amount", "total_supply += amount"],
        postconditions=["total_supply == sum(balances)"],
        events=["mint event emitted"],
        assetMovements=["token: protocol → to"],
        actorPermissions=["admin"],
        edgeCases=["mint(0)", "overflow on total supply", "mint to zero address"],
    ),
    "burn": FlowSpec(
        flow="burn",
        preconditions=["require_auth(&from)", "from balance >= amount"],
        stateTransitions=["balance[from] -= amount", "total_supply -= amount"],
        postconditions=["total_supply == sum(balances)"],
        events=["burn event emitted"],
        assetMovements=["token: from → burn"],
        actorPermissions=["from (authorised)"],
        edgeCases=["burn(0)", "burn more than balance", "burn entire supply"],
    ),
    "approve": FlowSpec(
        flow="approve",
        preconditions=["require_auth(&from)", "expiration_ledger > current ledger"],
        stateTransitions=["allowance[from][spender] = amount", "expiration set"],
        postconditions=["allowance reflects new value"],
        events=["approve event emitted"],
        assetMovements=[],
        actorPermissions=["from (authorised)"],
        edgeCases=["approve(0)", "re-approve without revoking", "expired allowance used"],
    ),
    "cross_contract_invoke": FlowSpec(
        flow="cross-contract invoke",
        preconditions=["target contract exists", "caller authorised"],
        stateTransitions=["target contract state changed per invoked function"],
        postconditions=["caller state consistent after invoke returns"],
        events=["contract-specific events"],
        assetMovements=["depends on target contract"],
        actorPermissions=["caller contract"],
        edgeCases=["re-entrancy via callback", "target contract panic", "resource exhaustion",
                    "incorrect auth forwarding"],
    ),
    "wasm_upgrade": FlowSpec(
        flow="WASM upgrade",
        preconditions=["require_auth(&admin)", "new WASM hash valid"],
        stateTransitions=["contract WASM bytecode replaced"],
        postconditions=["storage layout compatible", "admin key unchanged"],
        events=["upgrade event (if implemented)"],
        assetMovements=[],
        actorPermissions=["admin / governance"],
        edgeCases=["upgrade to broken WASM", "storage migration needed", "admin key change during upgrade"],
    ),
    "storage_extend_ttl": FlowSpec(
        flow="storage TTL extend",
        preconditions=["entry exists", "caller authorised (if gated)"],
        stateTransitions=["entry TTL extended to new ledger"],
        postconditions=["entry not expired before new TTL"],
        events=[],
        assetMovements=[],
        actorPermissions=["permissionless or owner"],
        edgeCases=["extend already-expired entry", "excessive TTL cost", "extend non-existent key"],
    ),
    "set_admin": FlowSpec(
        flow="set admin",
        preconditions=["require_auth(&current_admin)"],
        stateTransitions=["admin address updated"],
        postconditions=["only new admin can call admin functions"],
        events=["admin changed event (if implemented)"],
        assetMovements=[],
        actorPermissions=["current admin"],
        edgeCases=["set admin to zero/invalid address", "two-step vs immediate transfer"],
    ),
    "initialize": FlowSpec(
        flow="initialize",
        preconditions=["contract not already initialised"],
        stateTransitions=["admin set", "initial parameters stored"],
        postconditions=["initialise cannot be called again"],
        events=["initialise event (if implemented)"],
        assetMovements=[],
        actorPermissions=["deployer / permissionless (one-shot)"],
        edgeCases=["re-initialisation", "front-running initialise", "missing parameter validation"],
    ),
    "bridge_receive": FlowSpec(
        flow="bridge receive (Soroban)",
        preconditions=["message source is valid endpoint", "message not already processed", "payload verified"],
        stateTransitions=["message marked processed", "target state updated"],
        postconditions=["message cannot be replayed", "source chain verified"],
        events=["message received event"],
        assetMovements=["bridged token: bridge → recipient"],
        actorPermissions=["bridge relayer or permissionless"],
        edgeCases=["replay attack", "message ordering", "gas/resource limit on destination",
                    "cross-chain auth spoofing"],
    ),
}


def _match_soroban_flow_specs(
    entry_points: list[str],
    category: str,
) -> list[FlowSpec]:
    """Match Soroban entry points against Soroban flow-spec templates."""
    matched: list[FlowSpec] = []
    seen: set[str] = set()

    for ep in entry_points:
        ep_lower = ep.lower().replace("_", "")
        for flow_key, spec in _SOROBAN_FLOW_SPECS.items():
            if flow_key.replace("_", "") in ep_lower and flow_key not in seen:
                seen.add(flow_key)
                matched.append(FlowSpec(
                    flow=spec.flow,
                    preconditions=list(spec.preconditions),
                    stateTransitions=list(spec.stateTransitions),
                    postconditions=list(spec.postconditions),
                    events=list(spec.events),
                    assetMovements=list(spec.assetMovements),
                    actorPermissions=list(spec.actorPermissions),
                    edgeCases=list(spec.edgeCases),
                ))

    # Category-driven defaults
    cat_lower = category.lower()
    if "token" in cat_lower or "sep-41" in cat_lower or "sep41" in cat_lower:
        for key in ("transfer", "mint", "burn", "approve"):
            if key not in seen:
                seen.add(key)
                matched.append(_SOROBAN_FLOW_SPECS[key])
    if "bridge" in cat_lower:
        if "bridge_receive" not in seen:
            seen.add("bridge_receive")
            matched.append(_SOROBAN_FLOW_SPECS["bridge_receive"])

    return matched


# ── Soroban spec-drift detection ───────────────────────────────────────────

def _detect_soroban_spec_drift(
    threat_model: dict,
    fingerprint: dict,
    actors: dict,
) -> list[SpecDriftFinding]:
    """Detect Soroban-specific spec-drift patterns."""
    findings: list[SpecDriftFinding] = []

    # WASM upgrade without admin actor
    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    if upgrade_model and upgrade_model != "none":
        actor_names = [a.get("name", "").lower() for a in actors.get("actors", [])]
        if not any("admin" in n or "upgrade" in n or "owner" in n for n in actor_names):
            findings.append(SpecDriftFinding(
                layer="actors vs fingerprint",
                expected="Upgrade admin actor defined for WASM upgrade",
                actual="No upgrade/admin actor found despite upgradeable contract",
                severity="high",
            ))

    # Missing require_auth in entry points
    attack_surface = fingerprint.get("attackSurface", [])
    if not attack_surface:
        attack_surface = threat_model.get("attackSurface", {}).get("attackSurface", [])
    for item in (attack_surface if isinstance(attack_surface, list) else []):
        target = item.get("target", "") if isinstance(item, dict) else ""
        auth_note = item.get("authRequired", "") if isinstance(item, dict) else ""
        if target and isinstance(auth_note, str) and "none" in auth_note.lower():
            if any(kw in target.lower() for kw in ("admin", "set_", "upgrade", "pause", "init")):
                findings.append(SpecDriftFinding(
                    layer="attack surface vs auth",
                    expected=f"require_auth for privileged function '{target}'",
                    actual="No auth requirement documented",
                    severity="high",
                ))

    # Unenforced assumptions
    env_assumptions = threat_model.get("environmentAssumptions", [])
    for ea in (env_assumptions if isinstance(env_assumptions, list) else []):
        if isinstance(ea, dict) and not ea.get("enforcedInCode"):
            findings.append(SpecDriftFinding(
                layer="assumption vs code",
                expected=ea.get("assumption", ""),
                actual="Not enforced in code",
                severity="medium",
            ))

    return findings


# ── Soroban invariant extraction ───────────────────────────────────────────

def _extract_soroban_invariants(
    fingerprint: dict,
    actors: dict,
    threat_model: dict,
) -> Invariants:
    """Extract invariants from Soroban-specific artefacts."""
    accounting: list[InvariantEntry] = []
    authorization: list[InvariantEntry] = []
    lifecycle: list[InvariantEntry] = []
    economic: list[InvariantEntry] = []

    category = fingerprint.get("category", "").lower()

    # Token accounting invariants
    if "token" in category or "sep-41" in category or "sep41" in category:
        accounting.extend([
            InvariantEntry(
                id="acc-soroban-supply",
                description="total_supply == sum(balance[addr]) for all addresses",
                category="accounting",
                related=["transfer", "mint", "burn"],
            ),
            InvariantEntry(
                id="acc-soroban-no-negative",
                description="balance[addr] >= 0 for all addresses",
                category="accounting",
                related=["transfer", "burn"],
            ),
            InvariantEntry(
                id="acc-soroban-transfer-conservation",
                description="transfer: balance[from] + balance[to] is conserved",
                category="accounting",
                related=["transfer"],
            ),
        ])

    # Authorization invariants from actors
    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        powers = actor.get("powers", [])
        for power in powers[:3]:
            authorization.append(InvariantEntry(
                id=f"auth-soroban-{name.lower().replace(' ', '-')}",
                description=f"Only {name} can {power} (enforced via require_auth)",
                category="authorization",
                related=[name, power],
            ))

    # require_auth invariant
    authorization.append(InvariantEntry(
        id="auth-soroban-require-auth",
        description="All state-mutating functions call require_auth for the appropriate actor",
        category="authorization",
        related=["require_auth"],
    ))

    # Upgrade authorization
    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    if upgrade_model and upgrade_model != "none":
        authorization.append(InvariantEntry(
            id="auth-soroban-upgrade",
            description="Only authorised admin can invoke WASM upgrade",
            category="authorization",
            related=["upgrade", "env.deployer()"],
        ))

    # Storage TTL lifecycle
    lifecycle.append(InvariantEntry(
        id="lc-soroban-ttl-persistent",
        description="Persistent storage entries have TTL extended before critical access",
        category="lifecycle",
        related=["extend_ttl", "persistent"],
    ))
    lifecycle.append(InvariantEntry(
        id="lc-soroban-ttl-temporary",
        description="Temporary storage entries expire predictably and code handles missing entries",
        category="lifecycle",
        related=["temporary", "try_get", "has"],
    ))

    # Initialisation lifecycle
    lifecycle.append(InvariantEntry(
        id="lc-soroban-init-once",
        description="initialize() can only be called once (guarded by storage flag)",
        category="lifecycle",
        related=["initialize"],
    ))

    # State machine lifecycle from trust boundaries
    for ab in (threat_model.get("trustBoundaries", []) if isinstance(threat_model.get("trustBoundaries"), list) else []):
        name = ab.get("name", "") if isinstance(ab, dict) else str(ab)
        if any(kw in name.lower() for kw in ("queue", "epoch", "settlement", "lifecycle")):
            lifecycle.append(InvariantEntry(
                id=f"lc-soroban-{name[:20].lower().replace(' ', '-')}",
                description=f"State transitions in '{name}' only move forward",
                category="lifecycle",
                related=[name],
            ))

    if "bridge" in category:
        lifecycle.append(InvariantEntry(
            id="lc-soroban-bridge-replay",
            description="A bridge message cannot be processed twice",
            category="lifecycle",
            related=["bridge", "receive"],
        ))

    # Economic invariants
    economic.append(InvariantEntry(
        id="econ-soroban-resource-bound",
        description="All contract calls complete within Soroban resource limits (CPU, memory, ledger I/O)",
        category="economic",
        related=["resource_limits"],
    ))

    if "token" in category:
        economic.append(InvariantEntry(
            id="econ-soroban-decimal-consistency",
            description="Token decimals are consistent across all arithmetic operations",
            category="economic",
            related=["decimals", "transfer", "mint"],
        ))

    return Invariants(
        accounting=accounting,
        authorization=authorization,
        lifecycle=lifecycle,
        economic=economic,
    )


# ── Soroban source helpers ─────────────────────────────────────────────────

_RS_SOURCE_DIRS = ("contracts", "crates", "src", "programs")


def _find_rs_source_root(repo: Path) -> Path:
    """Return the first directory containing .rs files."""
    for d in _RS_SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.rs")):
            return candidate
    return repo


def _collect_rs_source_files(root: Path) -> list[Path]:
    """Collect .rs files excluding target/ directories."""
    return [
        p for p in sorted(root.rglob("*.rs"))
        if "target" not in p.parts
    ]


def _collect_rs_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Rust source for the LLM prompt."""
    source_root = _find_rs_source_root(repo)

    parts: list[str] = []
    total = 0
    for rs in _collect_rs_source_files(source_root):
        try:
            text = rs.read_text(errors="replace")
        except OSError:
            continue
        # Strip test modules
        text = re.sub(r"#\[cfg\(test\)\]\s*mod\s+\w+\s*\{.*", "", text, flags=re.DOTALL)
        header = f"// ── {rs.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


# ── spec-drift detection ───────────────────────────────────────────────────

def _detect_spec_drift(
    threat_model: dict,
    fingerprint: dict,
    actors: dict,
    value_flow: dict,
) -> list[SpecDriftFinding]:
    """Detect common spec-drift patterns from JSON artefact cross-referencing."""
    findings: list[SpecDriftFinding] = []

    # Upgrade model mismatch
    upgrade_model = fingerprint.get("upgradeModel", "")
    if upgrade_model and upgrade_model.lower() != "none":
        # Check if actors mention upgrade control
        actor_names = [a.get("name", "").lower() for a in actors.get("actors", [])]
        # Include "owner": an Ownable+UUPS protocol's upgrade actor is the Owner,
        # matching the Soroban twin at :497. (#996)
        if not any(
            "admin" in n or "proxy" in n or "upgrade" in n or "owner" in n
            for n in actor_names
        ):
            findings.append(SpecDriftFinding(
                layer="actors vs fingerprint",
                expected="Upgrade admin actor defined in actors.json",
                actual="No upgrade admin actor found despite upgradeable proxy",
                severity="high",
            ))

    # Fee documentation vs code
    fee_points = value_flow.get("feeExtractionPoints", [])
    if fee_points:
        # Check if there's a fee-related actor
        actor_powers = []
        for a in actors.get("actors", []):
            actor_powers.extend(a.get("powers", []))
        fee_powers = [p for p in actor_powers if "fee" in p.lower()]
        if not fee_powers:
            findings.append(SpecDriftFinding(
                layer="value-flow vs actors",
                expected="Fee management powers documented in actors.json",
                actual=f"Fee extraction at {len(fee_points)} points but no fee-control actor defined",
                severity="medium",
            ))

    # Custody model gaps
    custody = value_flow.get("valueCustody", {})
    direct = custody.get("direct", [])
    external = custody.get("external", [])
    if external and not direct:
        findings.append(SpecDriftFinding(
            layer="value-flow",
            expected="Protocol has direct custody of some assets",
            actual="All value custody is external — insolvency risk depends entirely on third parties",
            severity="medium",
        ))

    # Test coverage gaps for high-risk areas
    env_assumptions = threat_model.get("environmentAssumptions", [])
    for ea in env_assumptions:
        if isinstance(ea, dict) and not ea.get("enforcedInCode"):
            findings.append(SpecDriftFinding(
                layer="assumption vs code",
                expected=ea.get("assumption", ""),
                actual="Not enforced in code",
                severity="medium",
            ))

    return findings


# ── formal-expression derivation (#1308) ───────────────────────────────────

# A comparison / logical operator — the shape of a checkable boolean.
_CHECKABLE_OP_RE = re.compile(r"==|!=|<=|>=|<|>|&&|\|\|")


def _looks_checkable(text: str) -> bool:
    """True when *text* is a Solidity boolean expression p5 can assert verbatim.

    Mirrors the p5 harness gate (``invariant_harness._looks_checkable``): a
    comparison/logical operator plus a reference to the deployed ``target``
    instance, so the promoted assertion evaluates in the generated ``Invariants``
    scope. Free-form prose ("Only admin can upgrade") references no in-scope
    symbol and must stay ``expression == ""`` (a reviewer stub), never a
    fabricated assertion that would not compile. (#1308)
    """
    e = text.strip()
    return bool(_CHECKABLE_OP_RE.search(e)) and re.search(r"\btarget\b", e) is not None


def _derive_expression(entry: InvariantEntry) -> str:
    """Best-effort formal expression for *entry*, or ``""`` when only prose.

    Conservative on purpose — it never invents an expression from prose. It
    promotes a ``description`` that is *already* a checkable Solidity boolean over
    ``target`` (the #1254 shape) to the first-class ``expression`` field so p5
    asserts it and coverage counts it as machine-checked. Anything else is left
    empty for the auditor to fill in. (#1308)
    """
    if entry.expression.strip():
        return entry.expression
    desc = entry.description.strip()
    if _looks_checkable(desc):
        return desc
    return ""


def _populate_invariant_expressions(invariants: Invariants) -> Invariants:
    """Fill each entry's ``expression`` where derivable, in place. (#1308)"""
    for bucket in (invariants.accounting, invariants.authorization,
                   invariants.lifecycle, invariants.economic):
        for entry in bucket:
            expr = _derive_expression(entry)
            if expr and not entry.expression.strip():
                entry.expression = expr
    return invariants


# ── invariant extraction ───────────────────────────────────────────────────

def _extract_invariants(
    fingerprint: dict,
    value_flow: dict,
    actors: dict,
    threat_model: dict,
    attack_surface: dict | None = None,
) -> Invariants:
    """Extract formal invariants from threat model and fingerprint data."""
    attack_surface = attack_surface or {}
    accounting: list[InvariantEntry] = []
    authorization: list[InvariantEntry] = []
    lifecycle: list[InvariantEntry] = []
    economic: list[InvariantEntry] = []

    category = fingerprint.get("category", "").lower()
    ercs = [e.lower() for e in fingerprint.get("ercsDetected", [])]

    # Accounting invariants
    if any("4626" in e for e in ercs) or "vault" in category:
        accounting.extend([
            InvariantEntry(
                id="acc-1",
                description="token.balanceOf(vault) >= vault.totalAssets()",
                category="accounting",
                related=["deposit", "withdraw", "redeem"],
            ),
            InvariantEntry(
                id="acc-2",
                description="sum(balanceOf[user]) == totalSupply",
                category="accounting",
                related=["mint", "burn", "transfer"],
            ),
            InvariantEntry(
                id="acc-3",
                description="convertToAssets(totalSupply) <= totalAssets",
                category="accounting",
                related=["deposit", "redeem", "share-price"],
                # ERC4626 share-solvency, written against the deployed ``target``
                # so p5 asserts it directly (matches the library invariant, which
                # p5 dedups by expression). The prose ``description`` stays
                # human-readable; this is the machine-checkable form. (#1308)
                expression=(
                    "target.convertToAssets(target.totalSupply()) "
                    "<= target.totalAssets()"
                ),
            ),
            InvariantEntry(
                id="acc-round-deposit",
                description="deposit: shares rounded DOWN (favor vault)",
                category="accounting",
                related=["deposit", "convertToShares"],
            ),
            InvariantEntry(
                id="acc-round-withdraw",
                description="withdraw: assets rounded DOWN (favor vault)",
                category="accounting",
                related=["withdraw", "convertToAssets"],
            ),
            InvariantEntry(
                id="acc-round-mint",
                description="mint: assets rounded UP (favor vault)",
                category="accounting",
                related=["mint", "previewMint"],
            ),
            InvariantEntry(
                id="acc-round-redeem",
                description="redeem: assets rounded DOWN (favor vault)",
                category="accounting",
                related=["redeem", "previewRedeem"],
            ),
        ])

    if "lending" in category:
        accounting.extend([
            InvariantEntry(
                id="acc-4",
                description="totalAssets >= totalDebt + reserves",
                category="accounting",
                related=["borrow", "repay", "liquidation"],
            ),
            InvariantEntry(
                id="acc-5",
                description="sum(userBorrow) == totalBorrow",
                category="accounting",
                related=["borrow", "repay"],
            ),
            InvariantEntry(
                id="acc-round-liquidation",
                description="liquidation bonus: rounded DOWN (favor protocol)",
                category="accounting",
                related=["liquidation", "bonus"],
            ),
        ])

    custody = value_flow.get("valueCustody", {})
    if custody.get("direct"):
        accounting.append(InvariantEntry(
            id="acc-custody",
            description="sum(user_claims) <= token.balanceOf(protocol)",
            category="accounting",
            related=["solvency"],
        ))

    # Authorization invariants
    for actor in actors.get("actors", []):
        name = actor.get("name", "")
        powers = actor.get("powers", [])
        for power in powers[:3]:
            authorization.append(InvariantEntry(
                id=f"auth-{name.lower().replace(' ', '-')}",
                description=f"Only {name} can {power}",
                category="authorization",
                related=[name, power],
            ))

    upgrade_model = (fingerprint.get("upgradeModel") or "").lower()
    if upgrade_model and upgrade_model != "none":
        authorization.append(InvariantEntry(
            id="auth-upgrade",
            description="Only authorised admin can upgrade implementation",
            category="authorization",
            related=["upgrade", "proxy"],
        ))

    # Lifecycle invariants
    for ab in (threat_model.get("trustBoundaries", []) if isinstance(threat_model.get("trustBoundaries"), list) else []):
        name = ab.get("name", "") if isinstance(ab, dict) else str(ab)
        if any(kw in name.lower() for kw in ("queue", "epoch", "settlement", "lifecycle")):
            lifecycle.append(InvariantEntry(
                id=f"lc-{name[:20].lower().replace(' ', '-')}",
                description=f"State transitions in '{name}' only move forward",
                category="lifecycle",
                related=[name],
            ))

    if "bridge" in category:
        lifecycle.append(InvariantEntry(
            id="lc-bridge-replay",
            description="A bridge message cannot be processed twice",
            category="lifecycle",
            related=["bridge", "receive", "finalize"],
        ))

    # State machine completeness from attack-surface lifecycle states.
    # The lifecycle states {state, entryFunctions, exitFunctions} live on
    # attack-surface.json, not the threat model (which has no `lifecycle`
    # key). The threat_model reads are kept only as defensive fallbacks.
    lifecycle_states = attack_surface.get("lifecycle", [])
    if not lifecycle_states:
        lifecycle_states = threat_model.get("lifecycle", [])
    if not lifecycle_states:
        lifecycle_states = threat_model.get("attackSurface", {}).get("lifecycle", [])
    for ls in (lifecycle_states if isinstance(lifecycle_states, list) else []):
        state = ls.get("state", "") if isinstance(ls, dict) else ""
        entries = ls.get("entryFunctions", []) if isinstance(ls, dict) else []
        exits = ls.get("exitFunctions", []) if isinstance(ls, dict) else []
        if state:
            entries_str = ", ".join(entries[:3]) if entries else "unknown"
            exits_str = ", ".join(exits[:3]) if exits else "none"
            lifecycle.append(InvariantEntry(
                id=f"lc-sm-{state[:20].lower().replace(' ', '-')}",
                description=f"State '{state}' can only be entered via [{entries_str}] and exited via [{exits_str}]",
                category="lifecycle",
                related=[state] + entries[:2] + exits[:2],
            ))
    # Terminal state detection
    terminal = [ls for ls in (lifecycle_states if isinstance(lifecycle_states, list) else [])
                if isinstance(ls, dict) and not ls.get("exitFunctions")]
    for ts in terminal:
        st = ts.get("state", "")
        if st:
            lifecycle.append(InvariantEntry(
                id=f"lc-terminal-{st[:20].lower().replace(' ', '-')}",
                description=f"Terminal state '{st}' has no exit transitions — verify not reachable by accident",
                category="lifecycle",
                related=[st],
            ))

    # Economic invariants
    if any("4626" in e for e in ercs) or "vault" in category:
        economic.append(InvariantEntry(
            id="econ-share-price",
            description="Share price is monotonically non-decreasing (absent loss events)",
            category="economic",
            related=["deposit", "withdraw", "totalAssets"],
        ))

    fee_points = value_flow.get("feeExtractionPoints", [])
    if fee_points:
        economic.append(InvariantEntry(
            id="econ-fee-bound",
            description="Fee extraction is bounded (cannot exceed configured maximum per period)",
            category="economic",
            related=["fee"],
        ))

    mev = value_flow.get("mevExposure", {})
    if mev.get("slippageProtection"):
        economic.append(InvariantEntry(
            id="econ-slippage",
            description="Slippage protection prevents unbounded MEV extraction",
            category="economic",
            related=["swap", "mev"],
        ))

    return Invariants(
        accounting=accounting,
        authorization=authorization,
        lifecycle=lifecycle,
        economic=economic,
    )


# ── LLM-assisted invariant extraction ───────────────────────────────────────

_SOURCE_DIRS = ("src", "contracts", "solidity", "protocol")

_INVARIANT_SYSTEM = """\
You are a smart-contract security researcher.  Given Solidity source code, a \
protocol fingerprint, and existing invariants, extract **implicit invariants** \
from the code.  Focus on properties that are assumed but never tested:
  - balance-sheet identities (sum of parts equals total)
  - monotonicity (share price only goes up)
  - access control (only X can call Y)
  - state machine ordering (state A always before state B)
  - economic bounds (fees <= max, slippage <= limit)

Return a JSON object with four arrays — "accounting", "authorization", \
"lifecycle", "economic".  Each element has:
  "id" — short kebab-case identifier (e.g. "acc-total-supply")
  "description" — one-sentence property in Solidity-like pseudo-code or \
natural language
  "category" — one of "accounting", "authorization", "lifecycle", "economic"
  "related" — list of 1-4 function/variable names this invariant relates to

Return between 5 and 40 invariants depending on code complexity.  Prioritise \
high-value invariants that, if violated, would cause fund loss.  Do NOT \
duplicate invariants already provided.  Do NOT include markdown fences.\
"""

_SOROBAN_INVARIANT_SYSTEM = """\
You are a smart-contract security researcher.  Given Soroban (Rust) source \
code, a protocol fingerprint, and existing invariants, extract **implicit \
invariants** from the code.  Focus on properties that are assumed but never \
tested:
  - balance-sheet identities (sum of parts equals total)
  - require_auth enforcement (only X can call Y)
  - storage TTL lifecycle (entries not silently expired)
  - state machine ordering (state A always before state B)
  - resource bounds (CPU, memory, ledger I/O within limits)
  - cross-contract call trust (return values validated)
  - panic/unwrap safety (no DoS via unexpected panic)

Return a JSON object with four arrays — "accounting", "authorization", \
"lifecycle", "economic".  Each element has:
  "id" — short kebab-case identifier (e.g. "acc-total-supply")
  "description" — one-sentence property in Rust pseudo-code or natural \
language
  "category" — one of "accounting", "authorization", "lifecycle", "economic"
  "related" — list of 1-4 function/variable names this invariant relates to

Return between 5 and 40 invariants depending on code complexity.  Prioritise \
high-value invariants that, if violated, would cause fund loss or DoS.  \
Do NOT duplicate invariants already provided.  Do NOT include markdown fences.\
"""


def _collect_sources(repo: Path, *, max_chars: int = 120_000) -> str:
    """Concatenate in-scope Solidity source for the LLM prompt."""
    source_root = repo
    for d in _SOURCE_DIRS:
        candidate = repo / d
        if candidate.is_dir() and any(candidate.rglob("*.sol")):
            source_root = candidate
            break

    parts: list[str] = []
    total = 0
    for sol in sorted(source_root.rglob("*.sol")):
        if any(p in sol.parts for p in ("node_modules", "lib", "forge-std", "openzeppelin")):
            continue
        try:
            text = sol.read_text(errors="replace")
        except OSError:
            continue
        header = f"// ── {sol.relative_to(repo)} ──\n"
        if total + len(header) + len(text) > max_chars:
            break
        parts.append(header + text)
        total += len(header) + len(text)
    return "\n\n".join(parts)


def extract_invariants_llm(
    repo: Path,
    fingerprint: dict,
    existing_invariants: Invariants,
    *,
    output_dir: Path | None = None,
    framework: str = "",
) -> Invariants:
    """Extract invariants via LLM, deduplicating against existing ones.

    Returns an ``Invariants`` instance containing **only the new** entries.
    On failure, returns an empty ``Invariants`` (graceful degradation).
    """
    from audit_core.llm import available, complete_json, model_for_task

    is_soroban = framework.lower() == "soroban"

    if not available():
        _log("LLM backend not available, skipping invariant extraction")
        return Invariants()

    if is_soroban:
        source_text = _collect_rs_sources(repo)
        if not source_text:
            _log("no Rust sources found for LLM invariant extraction")
            return Invariants()
    else:
        source_text = _collect_sources(repo)
        if not source_text:
            _log("no Solidity sources found for LLM invariant extraction")
            return Invariants()

    system_prompt = _SOROBAN_INVARIANT_SYSTEM if is_soroban else _INVARIANT_SYSTEM

    # Collect existing IDs + descriptions for dedup
    existing_ids: set[str] = set()
    existing_descs: set[str] = set()
    for cat in (existing_invariants.accounting, existing_invariants.authorization,
                existing_invariants.lifecycle, existing_invariants.economic):
        for inv in cat:
            existing_ids.add(inv.id.lower())
            existing_descs.add(inv.description.lower())

    # Build user prompt
    source_label = "Rust (Soroban)" if is_soroban else "Solidity"
    user_parts = [f"## {source_label} Source\n\n{source_text}"]

    if fingerprint:
        user_parts.append(
            "## Fingerprint\n\n```json\n"
            + json.dumps(fingerprint, indent=2)[:8000]
            + "\n```"
        )

    if existing_ids:
        existing_text = "\n".join(
            f"- [{inv.id}] {inv.description}"
            for cat in (existing_invariants.accounting, existing_invariants.authorization,
                        existing_invariants.lifecycle, existing_invariants.economic)
            for inv in cat
        )
        user_parts.append(
            f"## Existing Invariants (do NOT duplicate these)\n\n{existing_text}"
        )

    user_prompt = "\n\n".join(user_parts)

    _log("extracting invariants with LLM …")

    try:
        raw = complete_json(
            system_prompt,
            user_prompt,
            schema={
                "type": "object",
                "properties": {
                    "accounting": {"type": "array", "items": {"type": "object"}},
                    "authorization": {"type": "array", "items": {"type": "object"}},
                    "lifecycle": {"type": "array", "items": {"type": "object"}},
                    "economic": {"type": "array", "items": {"type": "object"}},
                },
            },
            model=model_for_task("invariant_extraction"),
        )
    except RuntimeError as exc:
        _log(f"LLM invariant extraction failed: {exc}")
        return Invariants()

    # Parse response — accept both {"accounting": [...], ...} and flat [...]
    if isinstance(raw, list):
        # Flat list — bucket by category field
        buckets: dict[str, list[dict]] = {
            "accounting": [], "authorization": [], "lifecycle": [], "economic": [],
        }
        for item in raw:
            cat = (item.get("category", "accounting") if isinstance(item, dict) else "accounting").lower()
            if cat not in buckets:
                cat = "accounting"
            buckets[cat].append(item)
    elif isinstance(raw, dict):
        buckets = {
            "accounting": raw.get("accounting", []),
            "authorization": raw.get("authorization", []),
            "lifecycle": raw.get("lifecycle", []),
            "economic": raw.get("economic", []),
        }
    else:
        _log("LLM returned unexpected type for invariants")
        return Invariants()

    def _parse_entries(items: list, category: str) -> list[InvariantEntry]:
        entries: list[InvariantEntry] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            desc = item.get("description", "").strip()
            inv_id = item.get("id", "").strip()
            if not desc:
                continue
            # Dedup — only key on id when one is present; an empty id must not
            # be added to seen (it would then drop every later id-less entry
            # despite distinct descriptions). (#995)
            if (inv_id and inv_id.lower() in existing_ids) or desc.lower() in existing_descs:
                continue
            entries.append(InvariantEntry(
                id=inv_id or f"llm-{category[:3]}-{len(entries) + 1}",
                description=desc,
                category=category,
                related=item.get("related", []) if isinstance(item.get("related"), list) else [],
                # Keep LLM-derived invariants distinguishable from deterministic
                # ones, with a confidence, per doc 2.3.3. (#1000)
                confidence=(item.get("confidence") or "medium"),
                source="llm",
            ))
            if inv_id:
                existing_ids.add(inv_id.lower())
            existing_descs.add(desc.lower())
        return entries

    result = Invariants(
        accounting=_parse_entries(buckets.get("accounting", []), "accounting"),
        authorization=_parse_entries(buckets.get("authorization", []), "authorization"),
        lifecycle=_parse_entries(buckets.get("lifecycle", []), "lifecycle"),
        economic=_parse_entries(buckets.get("economic", []), "economic"),
    )

    total = (len(result.accounting) + len(result.authorization)
             + len(result.lifecycle) + len(result.economic))

    save_raw(output_dir, "llm-invariants", json.dumps(raw, indent=2))
    _log(f"LLM extracted {total} new invariants")
    return result


# ── orchestrator ────────────────────────────────────────────────────────────

def run_spec_reconstruction(
    repo: Path,
    fingerprint: dict,
    value_flow: dict,
    actors: dict,
    attack_surface: dict,
    existing_tm: dict,
    *,
    output_dir: Path | None = None,
    skip_tools: bool = False,
    llm: bool = False,
) -> tuple[ThreatModel, Invariants]:
    """Phase 2.3 — spec reconstruction.

    Returns a ``(ThreatModel, Invariants)`` tuple with ``flowSpecs``,
    ``specDriftFindings`` populated in the ThreatModel, and invariants
    in the Invariants object.
    """
    _log("starting spec reconstruction")

    framework = (fingerprint.get("framework") or "").lower()
    is_soroban = framework == "soroban"
    category = fingerprint.get("category", "")

    # Collect entry point names
    ep_names: list[str] = []
    for item in attack_surface.get("attackSurface", []):
        target = item.get("target", "")
        if target:
            ep_names.append(target)
    if not is_soroban:
        for af in fingerprint.get("abiFingerprints", []):
            for entry in af.get("recoveredABI", []):
                name = entry.get("name", "")
                if name:
                    ep_names.append(name)

    if is_soroban:
        flow_specs = _match_soroban_flow_specs(ep_names, category)
        drift_findings = _detect_soroban_spec_drift(existing_tm, fingerprint, actors)
        invariants = _extract_soroban_invariants(fingerprint, actors, existing_tm)
    else:
        flow_specs = _match_flow_specs(ep_names, category)
        drift_findings = _detect_spec_drift(existing_tm, fingerprint, actors, value_flow)
        invariants = _extract_invariants(
            fingerprint, value_flow, actors, existing_tm, attack_surface
        )

    # Scribble docgen and Bulloak BTT spec-coverage checks (Solidity only)
    if not skip_tools and not is_soroban:
        tool_dir = output_dir / "spec-tools" if output_dir else repo / "spec-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)

        annotated_flows = _run_scribble_docgen(repo, tool_dir)
        drift_findings.extend(_check_scribble_spec_coverage(annotated_flows, flow_specs))

        missing_branches = _run_bulloak_check(repo, tool_dir)
        drift_findings.extend(_check_bulloak_spec_coverage(missing_branches, flow_specs))

    # LLM-assisted invariant extraction
    if llm:
        tool_dir = output_dir / "spec-tools" if output_dir else repo / "spec-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)
        llm_inv = extract_invariants_llm(
            repo, fingerprint, invariants, output_dir=tool_dir,
            framework=framework,
        )
        invariants.accounting.extend(llm_inv.accounting)
        invariants.authorization.extend(llm_inv.authorization)
        invariants.lifecycle.extend(llm_inv.lifecycle)
        invariants.economic.extend(llm_inv.economic)

    # Populate the first-class formal ``expression`` field where derivable, so p5
    # compiles real assertions and p6/p8/coverage can report machine-checked vs
    # descriptive-only invariants. Runs after the LLM merge so LLM-supplied
    # checkable descriptions are promoted too. (#1308)
    _populate_invariant_expressions(invariants)

    _log(f"flow specs: {len(flow_specs)}, drift findings: {len(drift_findings)}")
    _log(f"invariants: accounting={len(invariants.accounting)}, "
         f"auth={len(invariants.authorization)}, "
         f"lifecycle={len(invariants.lifecycle)}, "
         f"economic={len(invariants.economic)}")

    result = ThreatModel(
        flowSpecs=flow_specs,
        specDriftFindings=drift_findings,
    )

    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "riskClusters", "topBugClasses",
                     "reviewQueue", "traceSpecs", "privilegeMatrix",
                     "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.3 — Spec Reconstruction ===",
        "",
        f"Flow specs: {len(flow_specs)}",
        f"Spec-drift findings: {len(drift_findings)}",
        f"Invariants: {len(invariants.accounting) + len(invariants.authorization) + len(invariants.lifecycle) + len(invariants.economic)}",
        "",
        "--- Flow Specs ---",
    ]
    for fs in flow_specs:
        lines.append(f"  {fs.flow}: pre={len(fs.preconditions)}, post={len(fs.postconditions)}, edges={len(fs.edgeCases)}")
    lines.append("")
    lines.append("--- Spec Drift ---")
    for sd in drift_findings:
        lines.append(f"  [{sd.severity}] {sd.layer}: expected='{sd.expected[:60]}', actual='{sd.actual[:60]}'")
    lines.append("")
    lines.append("--- Invariants ---")
    for cat_name, cat_list in [
        ("accounting", invariants.accounting),
        ("authorization", invariants.authorization),
        ("lifecycle", invariants.lifecycle),
        ("economic", invariants.economic),
    ]:
        for inv in cat_list:
            lines.append(f"  [{cat_name}] {inv.id}: {inv.description}")
    save_raw(output_dir, "spec-reconstruction", "\n".join(lines))

    _log("done")
    return result, invariants
