"""
Phase 2.3 — Spec Reconstruction

Reconstructs flow specifications from code-level artefacts, detects
spec drift across documentation layers, and extracts formal invariants.

→ populates ``threat-model.json  flowSpecs[]``, ``specDriftFindings[]``
→ populates ``invariants.json``
"""

from __future__ import annotations

import re
from pathlib import Path

from audit_core.models import (
    FlowSpec,
    InvariantEntry,
    Invariants,
    SpecDriftFinding,
    ThreatModel,
)

# Shared with `design_model_check`, which harvests state variables out of the
# very expressions this module writes: both used to ship names the target does
# not have, and the rule for when the member set is trustworthy belongs in one
# place. (#3408, #3410)
from audit_core.phases.p2_threat_modeling.target_surface import (
    target_members as _target_members,
)
from audit_core.phases.p2_threat_modeling.target_surface import (
    unknown_members,
)

# p5 is the *consumer* of the ``expression`` field this phase promotes — it
# asserts the string verbatim in the generated Invariants suite — so p5's gate is
# the only correct definition of "checkable" here. This file used to carry its
# own copy, which drifted: it accepted the bare word ``target`` where p5 (#1801)
# requires a real ``target.`` member access, so an arrow-style boundary name
# ("Vault -> target settlement queue") had its prose promoted into ``expression``
# and p5 emitted ``assertTrue(<prose>)`` — a ParserError that takes the whole
# generated suite out of the run while coverage still counts it machine-checked.
# Import the one gate so the two cannot drift apart again. (#2518)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import _looks_checkable
from audit_core.runner import log, run, save_raw, which

PHASE = "2.3"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_str_list(value: object) -> list[str]:
    """Coerce *value* to a list of strings; a bare string is one element.

    ``entryFunctions: "open"`` becomes ``["open"]`` rather than being
    char-iterated into ``['o', 'p', 'e', 'n']`` (or crashing the phase on
    ``[state] + entries``); anything else degrades to ``[]``. Mirrors the p4
    twin (``lifecycle_review._as_str_list``), which already coerces the identical
    attack-surface field. (#2517)
    """
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    if isinstance(value, tuple):
        return [x for x in value if isinstance(x, str)]
    return []


# ── scribble docgen — spec coverage check ──────────────────────────────────

def _run_scribble_docgen(
    repo: Path,
    output_dir: Path,
) -> tuple[list[str], str | None]:
    """Extract Scribble annotations from source.

    Returns ``(annotated_flows, skipped_reason)``; *skipped_reason* is non-``None``
    only when the ``scribble`` binary is absent.

    The annotation extraction is a pure text scan that never needed the binary,
    but the whole function used to be gated on ``which("scribble")`` and return
    ``[]`` — indistinguishable from "this repo carries no annotations". The
    caller turned that empty list into low-severity spec-drift findings, so an
    uninstalled tool (the normal case — ``doctor`` lists scribble as missing) was
    reported to the client as protocol spec drift against flows that *are*
    annotated. Scan the sources unconditionally and skip only the subprocess.
    (#2519)
    """
    have_scribble = bool(which("scribble"))
    skipped_reason = None if have_scribble else "scribble not installed"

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

    if annotated_flows and have_scribble:
        result = run(
            ["scribble", "--output-mode", "json"] + [str(f) for f in list(source_root.rglob("*.sol"))[:20]],
            cwd=repo,
            timeout=60,
        )
        save_raw(output_dir, "scribble-docgen", result.stdout + result.stderr)
        _log(f"scribble docgen found {len(annotated_flows)} annotations")
    elif annotated_flows:
        _log(f"scribble absent; text scan found {len(annotated_flows)} annotations")
    elif not have_scribble:
        _log("scribble absent and no annotations in the scanned source root")
    else:
        _log("no scribble annotations found for docgen")

    return annotated_flows, skipped_reason


def _check_scribble_spec_coverage(
    annotated_flows: list[str],
    flow_specs: list[FlowSpec],
    skipped_reason: str | None = None,
) -> list[SpecDriftFinding]:
    """Check if flow specs have matching Scribble annotations."""
    findings: list[SpecDriftFinding] = []

    if not flow_specs:
        return findings

    # Withhold rather than guess: with the binary absent *and* the text scan
    # finding nothing, "the repo uses no Scribble" is indistinguishable from
    # "the annotations live outside the single source root this scan picked",
    # and the docgen run that would have settled it never happened. Emitting one
    # low-severity finding per flow on that basis is a wall of false alarms.
    # Annotations that *were* found are a sound signal, so drift is still
    # reported against them even when the binary is missing. (#2519)
    if skipped_reason and not annotated_flows:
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
        assetMovements=["token moves from user to vault"],
        actorPermissions=["permissionless"],
        edgeCases=["deposit(0)", "deposit(type(uint256).max)", "fee-on-transfer token", "first depositor"],
    ),
    "withdraw": FlowSpec(
        flow="withdraw",
        preconditions=["assets <= maxWithdraw(owner)", "caller is owner or approved"],
        stateTransitions=["totalSupply -= shares", "balanceOf[owner] -= shares", "totalAssets -= assets"],
        postconditions=["token.balanceOf(vault) >= totalAssets", "shares burned match preview"],
        events=["Withdraw(caller, receiver, owner, assets, shares)"],
        assetMovements=["token moves from vault to receiver"],
        actorPermissions=["owner or approved spender"],
        edgeCases=["withdraw(0)", "withdraw more than balance", "rounding direction favours vault"],
    ),
    "redeem": FlowSpec(
        flow="redeem",
        preconditions=["shares <= balanceOf[owner]", "caller is owner or approved"],
        stateTransitions=["totalSupply -= shares", "balanceOf[owner] -= shares"],
        postconditions=["assets returned match preview", "vault remains solvent"],
        events=["Withdraw(caller, receiver, owner, assets, shares)"],
        assetMovements=["token moves from vault to receiver"],
        actorPermissions=["owner or approved spender"],
        edgeCases=["redeem(0)", "redeem all shares", "share price manipulation via donation"],
    ),
    "borrow": FlowSpec(
        flow="borrow",
        preconditions=["borrower has sufficient collateral", "interest is accrued before borrow"],
        stateTransitions=["totalBorrow += amount", "userBorrow[user] += amount"],
        postconditions=["health factor > minimum", "totalBorrow consistent"],
        events=["Borrow(user, amount)"],
        assetMovements=["token moves from pool to borrower"],
        actorPermissions=["collateralised caller"],
        edgeCases=["borrow max", "borrow 0", "borrow right at health threshold"],
    ),
    "repay": FlowSpec(
        flow="repay",
        preconditions=["amount > 0", "borrower has outstanding debt"],
        stateTransitions=["totalBorrow -= amount", "userBorrow[user] -= amount"],
        postconditions=["userBorrow >= 0", "no dust debt remains or dust is forgiven"],
        events=["Repay(user, amount)"],
        assetMovements=["token moves from repayer to pool"],
        actorPermissions=["permissionless (anyone can repay)"],
        edgeCases=["repay more than owed", "repay exact dust amount", "interest accrual timing"],
    ),
    "liquidation": FlowSpec(
        flow="liquidation",
        preconditions=["position health factor < threshold", "interest is accrued"],
        stateTransitions=["borrower debt reduced", "collateral transferred with bonus"],
        postconditions=["health factor improved or position closed", "bonus bounded"],
        events=["Liquidation(liquidator, borrower, amount, collateral)"],
        assetMovements=["collateral moves from borrower to liquidator",
                        "repayment moves from liquidator to pool"],
        actorPermissions=["permissionless when position is unhealthy"],
        edgeCases=["liquidate healthy position", "100% liquidation", "bad debt socialisation"],
    ),
    "reward_claim": FlowSpec(
        flow="reward claim",
        preconditions=["user has accrued rewards", "reward index is current"],
        stateTransitions=["userRewards[user] = 0", "rewardIndex updated"],
        postconditions=["no double-claim possible", "reward token balance consistent"],
        events=["RewardClaimed(user, amount)"],
        assetMovements=["reward token moves from distributor to user"],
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
        assetMovements=["bridged token moves from bridge to recipient"],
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
        assetMovements=["token moves from pool to borrower, then back to pool plus fee"],
        actorPermissions=["permissionless"],
        edgeCases=[
            "borrow entire pool", "zero-fee flash loan", "reentrancy during callback",
            "manipulate oracle/price during callback", "manipulate governance votes during callback",
            "flash-mint token supply spike",
        ],
    ),
}


def _copy_flow_spec(spec: FlowSpec) -> FlowSpec:
    """Return a copy of *spec* with its (mutable) list fields duplicated.

    The templates in ``_FLOW_SPECS`` / ``_SOROBAN_FLOW_SPECS`` are module-global
    and long-lived — the ``audit-core-mcp`` process reuses them across audits —
    so every returned spec must be a fresh object. Handing a consumer the shared
    template (and letting it mutate a list field in place) would corrupt the
    template for every subsequent audit that hits the same default.
    """
    return FlowSpec(
        flow=spec.flow,
        preconditions=list(spec.preconditions),
        stateTransitions=list(spec.stateTransitions),
        postconditions=list(spec.postconditions),
        events=list(spec.events),
        assetMovements=list(spec.assetMovements),
        actorPermissions=list(spec.actorPermissions),
        edgeCases=list(spec.edgeCases),
    )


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
                matched.append(_copy_flow_spec(spec))

    # Category-driven defaults. Copy the template here too — the category path
    # must never leak the shared module-global spec object to the caller.
    cat_lower = (category or "").lower()
    if "vault" in cat_lower or "4626" in cat_lower:
        for key in ("deposit", "withdraw", "redeem"):
            if key not in seen:
                seen.add(key)
                matched.append(_copy_flow_spec(_FLOW_SPECS[key]))
    if "lending" in cat_lower:
        for key in ("borrow", "repay", "liquidation"):
            if key not in seen:
                seen.add(key)
                matched.append(_copy_flow_spec(_FLOW_SPECS[key]))
    if "bridge" in cat_lower:
        if "bridge_receive" not in seen:
            seen.add("bridge_receive")
            matched.append(_copy_flow_spec(_FLOW_SPECS["bridge_receive"]))

    return matched


# ── Soroban flow-spec generation ───────────────────────────────────────────

_SOROBAN_FLOW_SPECS: dict[str, FlowSpec] = {
    "transfer": FlowSpec(
        flow="transfer",
        preconditions=["require_auth(&from)", "amount > 0", "from balance >= amount"],
        stateTransitions=["balance[from] -= amount", "balance[to] += amount"],
        postconditions=["total supply unchanged", "no negative balances"],
        events=["transfer event emitted"],
        assetMovements=["token moves from `from` to `to`"],
        actorPermissions=["from (authorised via require_auth)"],
        edgeCases=["transfer(0)", "transfer to self", "transfer entire balance", "expired auth"],
    ),
    "mint": FlowSpec(
        flow="mint",
        preconditions=["require_auth(&admin)", "amount > 0"],
        stateTransitions=["balance[to] += amount", "total_supply += amount"],
        postconditions=["total_supply == sum(balances)"],
        events=["mint event emitted"],
        assetMovements=["token moves from protocol to `to`"],
        actorPermissions=["admin"],
        edgeCases=["mint(0)", "overflow on total supply", "mint to zero address"],
    ),
    "burn": FlowSpec(
        flow="burn",
        preconditions=["require_auth(&from)", "from balance >= amount"],
        stateTransitions=["balance[from] -= amount", "total_supply -= amount"],
        postconditions=["total_supply == sum(balances)"],
        events=["burn event emitted"],
        assetMovements=["token moves from `from` to burn"],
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
        assetMovements=["bridged token moves from bridge to recipient"],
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
            if flow_key in seen:
                continue
            key_stripped = flow_key.replace("_", "")
            # Mirror the #980 verb-fragment fallback: descriptive template keys
            # carry a domain prefix (wasm_upgrade, storage_extend_ttl) while the
            # real entry-point name is the part after that prefix (upgrade,
            # extend_ttl). Match the namespace-stripped suffix — and the terminal
            # verb — as fragments so those keys match real function names.
            suffix = (
                flow_key.split("_", 1)[1].replace("_", "")
                if "_" in flow_key else ""
            )
            action = flow_key.rsplit("_", 1)[-1]
            if (
                key_stripped in ep_lower
                or (len(suffix) >= 4 and suffix in ep_lower)
                or (len(action) >= 4 and action in ep_lower)
            ):
                seen.add(flow_key)
                matched.append(_copy_flow_spec(spec))

    # Category-driven defaults. Copy the template so the category path never
    # leaks the shared module-global spec object to the caller.
    cat_lower = (category or "").lower()
    if "token" in cat_lower or "sep-41" in cat_lower or "sep41" in cat_lower:
        for key in ("transfer", "mint", "burn", "approve"):
            if key not in seen:
                seen.add(key)
                matched.append(_copy_flow_spec(_SOROBAN_FLOW_SPECS[key]))
    if "bridge" in cat_lower:
        if "bridge_receive" not in seen:
            seen.add("bridge_receive")
            matched.append(_copy_flow_spec(_SOROBAN_FLOW_SPECS["bridge_receive"]))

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

    category = (fingerprint.get("category") or "").lower()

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

    # Authorization invariants from actors. Fold the power into the id (mirrors
    # the Solidity twin): N powers must yield N distinct, id-keyable invariants
    # rather than N entries sharing one actor-name-only id.
    for actor in actors.get("actors", []):
        name = actor.get("name") or ""
        powers = actor.get("powers", [])
        name_slug = name.lower().replace(" ", "-")
        for power in powers[:3]:
            power_slug = str(power).lower().replace(" ", "-")
            authorization.append(InvariantEntry(
                id=f"auth-soroban-{name_slug}-{power_slug}",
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
        actor_powers: list[object] = []
        for a in actors.get("actors") or []:
            if isinstance(a, dict):
                actor_powers.extend(a.get("powers") or [])
        # Coerce with ``str`` like every other consumer of the powers list
        # (:614, :944). A structured power (``{"action": "setFee"}``) is an
        # ordinary hand-written actors.json shape and crashed this path with
        # ``AttributeError: 'dict' object has no attribute 'lower'``, aborting
        # the whole 2.3 phase before any artefact was written — while the
        # invariant-extraction path over the very same list survived. (#2547)
        fee_powers = [p for p in actor_powers if "fee" in str(p).lower()]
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
            actual="All value custody is external, so insolvency risk depends entirely on third parties",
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

def _derive_expression(entry: InvariantEntry) -> str:
    """Best-effort formal expression for *entry*, or ``""`` when only prose.

    Conservative on purpose — it never invents an expression from prose. It
    promotes a ``description`` that is *already* a checkable Solidity boolean over
    ``target`` (the #1254 shape) to the first-class ``expression`` field so p5
    asserts it and coverage counts it as machine-checked. Anything else is left
    empty for the auditor to fill in. (#1308)

    The gate is p5's own ``_looks_checkable``, imported at the top of this module
    rather than re-implemented: p2 promoting on a *looser* test than the phase
    that has to compile the result is what produced uncompilable asserts. (#2518)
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

#: Authorization invariants emitted per actor. The old bare ``powers[:3]``
#: dropped 41 of 68 powers on the reference target -- the `owner` actor has 23
#: and contributed 3 -- with nothing recorded, so `invariants.json` read as the
#: complete set. Raised to cover a realistic privileged role, and whatever it
#: still truncates is now reported in ``coverageLimitation``. (#3313)
MAX_POWERS_PER_ACTOR = 25


#: Words that mark a power as reaching the protocol's price, its money, or its
#: upgrade authority — the powers a cap must never truncate.
#:
#: The cut was a plain source-order slice, so WHICH powers were dropped was
#: decided by file-walk order rather than by what they can do. On the Mochi
#: target the walk put `MochiEngine`'s eleven `change*` setters first and pushed
#: the entire CSSR/adapter surface past the cut: `setPriceSource`,
#: `setFiatPriceAdapter`, `setLiquiditySource`, `setFeed`, `addKeyCurrency`, …
#: On a CDP protocol the oracle-configuration authority is the single
#: highest-leverage privilege — it sets the price every borrow mints against —
#: and it is exactly what the truncation took. The eleven setters that survived
#: are important too; they survived by accident. (#3568, #3313)
_POWER_RISK_WORDS: tuple[tuple[str, int], ...] = (
    (r"upgrade|implementation|beacon|template|proxy", 5),
    (r"oracle|price|feed|adapter|source|liquidity|rate|twap", 4),
    (r"withdraw|transfer|mint|burn|sweep|drain|claim|redeem|treasury|fee", 3),
    (r"pause|freeze|halt|stop|shutdown|delist|remove|revoke|blacklist", 2),
)
_POWER_RISK_RE = tuple(
    (re.compile(pat, re.IGNORECASE), rank) for pat, rank in _POWER_RISK_WORDS)


def power_risk_rank(power: str) -> int:
    """How much a power reaches, 5 (upgrade) down to 1 (unclassified). Pure.

    The same shape as `privilege_minimization._reach_rank`, keyed on the power
    name because that is all `actors.json` carries at this point in the phase.
    A cap that keeps the top 25 by reach is defensible; one that keeps the first
    25 by filesystem order is not. (#3568)
    """
    text = str(power or "")
    return max((rank for pat, rank in _POWER_RISK_RE if pat.search(text)),
               default=1)


def rank_powers(powers: list) -> list:
    """*powers* ordered by reach, highest first, ties in source order. Pure.

    Stable, so the ordering within one risk band is still the discovery order a
    reader can follow back to the tree. (#3568)
    """
    return sorted(powers or [], key=lambda p: -power_risk_rank(p))


#: A trailing ` (path/to/File.sol)` provenance suffix, and a trailing `()`.
#: `actors.json` lists both `depositRewardTokens` and
#: `depositRewardTokens (contracts/DelegatedStaking.sol)` as separate powers, so
#: each became its own invariant id and the authorization tier came out ~24%
#: inflated with the same property written twice. (#3642)
_POWER_PROVENANCE_RE = re.compile(r"\s*\([^()]*\.(?:sol|rs|cairo|move)\)\s*$")
_POWER_CALL_SUFFIX_RE = re.compile(r"\s*\(\s*\)\s*$")

#: A power that is PROSE ABOUT the actor rather than a member it can call.
#: `actors.json` legitimately records "none enforced in code - the operator
#: address is stored on the Validator struct and never read by any
#: authorization check" — correct and useful, and pasted into an `Only X can Y`
#: template it asserts the exact opposite of what it says. (#3642)
_POWER_NEGATION_RE = re.compile(
    r"^\s*(?:none|no\b|not\b|nothing|n/?a\b|unknown|unenforced)", re.IGNORECASE)

#: How long a power may be before it is prose. A member reference is a name,
#: optionally qualified and optionally with a short note; a sentence is not.
_MAX_POWER_WORDS = 8
_MAX_POWER_CHARS = 80


def normalise_power(power: object) -> str:
    """*power* with its provenance suffix and trailing ``()`` stripped. Pure."""
    text = str(power or "").strip()
    text = _POWER_PROVENANCE_RE.sub("", text)
    return _POWER_CALL_SUFFIX_RE.sub("", text).strip()


def power_is_member_reference(power: object) -> bool:
    """Whether *power* names something callable, rather than describing the actor.

    A negation ("none enforced in code …") is a finding ABOUT the actor, and a
    sentence is prose; neither belongs on the right-hand side of "Only X can".
    (#3642)
    """
    text = normalise_power(power)
    if not text or _POWER_NEGATION_RE.match(text):
        return False
    return len(text) <= _MAX_POWER_CHARS and len(text.split()) <= _MAX_POWER_WORDS


def actor_is_corroborated(
    actor: dict, threat_model: dict, source_names: set[str],
) -> bool:
    """Whether this role resolves to anything outside the actor artifact. (#3642)

    #3631 fixed the MINT — `control_plane_scan` inventing an `_rescuer` actor
    from a function name with no access-control check. This is the second
    consumer, and fixing the mint is necessary but not sufficient: this producer
    reads the raw actor artifact, so whatever lands there becomes an
    authorization invariant regardless.

    Corroboration is any of: the actor names the modifier or role that enforces
    it, the name appears in the target's own member set, or the threat model
    kept it.

    The threat model is evidence only when it HAS an actor set. That is the
    channel through which a lead's correction reaches this producer — on the
    run that exposed this the lead had explicitly excluded `_rescuer` and
    `invariants.json` carried it anyway — but an absent or empty actor list
    means p2 has not spoken, not that it rejected everything. Treating silence
    as rejection marks every real actor low on any run where the threat model
    is not yet written, which is most of them.
    """
    name = str(actor.get("name") or "").strip()
    if not name:
        return False
    if any(str(v).strip() for v in (actor.get("enforcedBy") or {}).values()):
        return True
    if name.lstrip("_").lower() in source_names:
        return True
    tm_actors = {
        str(a.get("name") or a).strip().lower()
        for a in (threat_model.get("actors") or [])
    }
    if not tm_actors:
        return True   # p2 has not spoken; silence is not exclusion
    return name.lower() in tm_actors


def _contract_of(custody_entry: str) -> str:
    """The contract name from a value-flow custody entry.

    Entries read ``"contracts/RCOrderbook.sol (bridge custody: nonce++)"``, so
    the path and any parenthetical note are stripped down to ``RCOrderbook``.
    """
    head = custody_entry.split("(")[0].strip()
    return Path(head).stem or head


#: An invariant reconstructed from the target's own fingerprint, value flow or
#: actor set, versus one emitted from a protocol-class template. (#3410)
ORIGIN_DERIVED = "derived"
ORIGIN_TEMPLATE = "template"


def _template(entries: list[InvariantEntry]) -> list[InvariantEntry]:
    """Mark *entries* as protocol-class boilerplate rather than reconstruction."""
    for e in entries:
        e.origin = ORIGIN_TEMPLATE
    return entries


_MEMBER_CALL_RE = re.compile(r"target\.(\w+)\s*\(")

#: An arrow written into a state name: `Uninitialized -> Initialized`,
#: `Open --> Closed`. It is an edge, not a node. (#3604)
_TRANSITION_ARROW_RE = re.compile(r"-{1,2}>|=>")
#: The state a generated lifecycle description is *about*, e.g.
#: ``Terminal state 'Status.Liquidated' has no exit transitions``.
_DESCRIBED_STATE_RE = re.compile(r"\bstate\s+'([^']+)'", re.IGNORECASE)


def _is_transition_label(state: str) -> bool:
    """Whether *state* is an arrow-notation transition rather than a state."""
    return bool(_TRANSITION_ARROW_RE.search(str(state or "")))


def _lifecycle_expression_mismatch(entry: InvariantEntry) -> str:
    """Why *entry*'s expression is not about the state it describes, or ``""``.

    A lifecycle description is a claim about one named state; an expression that
    never mentions that state is a claim about something else. On the reported
    target ``Terminal state 'Uninitialized -> Initialized' has no exit
    transitions`` shipped beside ``MochiVault(v).debtIndex() >= 1e18``, and both
    survived consolidation as ``machineCheckable: true``.

    Substituting a *different, true* expression is worse than a tautology: a
    tautology is recognisable as vacuous, whereas the debt-index floor will PASS
    and its pass reads as evidence for the terminal-state claim. So the
    expression is dropped back to prose, where the p2E prepare/apply pass asks
    for a real one — the same treatment #3410 gave a template expression naming
    a member the target does not have. (#3604)
    """
    if entry.category != "lifecycle" or not entry.expression.strip():
        return ""
    m = _DESCRIBED_STATE_RE.search(entry.description or "")
    if not m:
        return ""
    state = m.group(1).strip()
    # `Status.Liquidated` binds on either half; a bare `Paused` on itself.
    tokens = [t for t in re.split(r"[^\w]+", state) if t]
    if not tokens:
        return ""
    expr = entry.expression.lower()
    if any(t.lower() in expr for t in tokens):
        return ""
    return (
        f"lifecycle expression dropped: the description is about state "
        f"'{state}' and the expression never mentions it"
    )


def _verified_expression(expression: str, members: set[str]) -> tuple[str, str]:
    """``(expression, reason)`` — the expression, or ``""`` and why it was dropped.

    A hard-coded ``expression`` is only safe when its precondition is exact. On a
    target that is not an ERC-4626 vault, ``acc-3`` shipped
    ``target.convertToAssets(target.totalSupply()) <= target.totalAssets()``,
    naming three members of which two do not exist — and it was self-sealing,
    because `apply_invariant_expressions` never overwrites a non-empty
    expression, so the wrong one could never be corrected through the intended
    path. An invariant with an *empty* expression is visible as unfinished work
    and gets asked about; one with a *wrong* expression looks finished and is
    never re-examined. So an expression naming a member the target does not have
    is dropped back to prose, where the p2E prepare/apply pass will ask for a
    real one. Verification is skipped when *members* is empty, which means the
    member set is unknown rather than empty. (#3410)
    """
    missing = unknown_members(expression, members, _MEMBER_CALL_RE)
    if not missing:
        return expression, ""
    return "", (
        "template expression dropped: the target has no "
        + ", ".join(missing)
    )


def _finalise_invariants(
    invariants: Invariants, fingerprint: dict, attack_surface: dict,
) -> Invariants:
    """Stamp each invariant's origin and drop expressions the target cannot bear.

    Runs for both the Solidity and the Soroban extraction, so neither can grow a
    template block that ships unlabelled or an expression that names nothing.
    (#3410)
    """
    buckets = (invariants.accounting, invariants.authorization,
               invariants.lifecycle, invariants.economic)

    # Everything the template helper did not claim was reconstructed from this
    # target's own fingerprint, value flow, actors or lifecycle. Stamping the
    # complement (rather than each site) means a new derived invariant is
    # labelled correctly by default, and only boilerplate has to say so.
    for bucket in buckets:
        for entry in bucket:
            if not entry.origin:
                entry.origin = ORIGIN_DERIVED

    members = _target_members(fingerprint, attack_surface)
    dropped: list[str] = []
    for bucket in buckets:
        for entry in bucket:
            verified, reason = _verified_expression(entry.expression, members)
            if reason:
                entry.expression = verified
                dropped.append(f"{entry.id} ({reason})")
                continue
            # A lifecycle expression that is not about the state its description
            # names is a substitution, and a passing substitution reads as
            # evidence for the claim it is not about. (#3604)
            mismatch = _lifecycle_expression_mismatch(entry)
            if mismatch:
                entry.expression = ""
                dropped.append(f"{entry.id} ({mismatch})")
    if dropped:
        note = (
            f"dropped {len(dropped)} expression(s) that this target cannot bear: "
            + "; ".join(dropped)
        )
        _log(note)
        invariants.coverageLimitation = (
            f"{invariants.coverageLimitation} {note}".strip()
            if invariants.coverageLimitation else note
        )
    return invariants


# ── typed-model decisions (#3815, #3821, #3828) ───────────────────────────
#
# Three judgements in this module are keyword or shape tests: which protocol-
# class template applies (a category substring admitted an index protocol into
# the ERC-4626 block, #3410), whether an actor is real and a power is a member
# (#3631, #3642) and how much a power reaches (#3568), and whether an
# expression states its description (token overlap, #3604). Each is asked of
# the code once per run when the model is on, and each answer sits beside the
# heuristic one as ``heuristicValue``. With the model off nothing below runs.

#: Template block -> the property the block assumes the target has.
TEMPLATE_PRECONDITIONS: dict[str, str] = {
    "erc4626": (
        "Does this target implement the ERC-4626 tokenized-vault interface "
        "(deposit/mint/withdraw/redeem, convertToShares/convertToAssets, "
        "totalAssets) for its own shares?"),
    "vault-shares": (
        "Does this target issue shares that represent a claim on assets it "
        "custodies, so that every share must stay backed by those assets?"),
    "lending": (
        "Does this target lend assets against collateral, tracking borrows, "
        "repayments and liquidations?"),
    "share-price": (
        "Does this target have a share price (assets per share) that holders "
        "expect never to fall outside loss events?"),
}


def _gate(answers: object, block: str, heuristic: bool, record: dict) -> bool:
    """Whether *block* is instantiated: the model when confident, else *heuristic*."""
    from audit_core import jev

    get = getattr(answers, "get", None)
    a = get(f"tpl_{block.replace('-', '_')}") if get else None
    if a is None:
        return heuristic
    state = jev.noul_state(a)
    decided = heuristic if state == "unknown" else state == "yes"
    record[block] = a.record(state=state, heuristicValue=heuristic,
                             instantiated=decided)
    return decided


def ask_template_gate(repo: Path | None, fingerprint: dict,
                      output_dir: Path | None):
    """One request, a Noul per template block. ``None`` with the model off."""
    from audit_core import jev
    from audit_core.jev import Noul
    from audit_core.jev_questions import signatures

    if not jev.enabled():
        return None
    state = {
        "fingerprint": {k: fingerprint.get(k) for k in (
            "category", "ercsDetected", "standardsDetected", "upgradeModel",
            "protocolType") if fingerprint.get(k)},
        "functions": signatures(repo, limit=300),
    }
    questions = {f"tpl_{b.replace('-', '_')}": Noul(q)
                 for b, q in TEMPLATE_PRECONDITIONS.items()}
    r = jev.ask(state, questions, output_dir=output_dir, phase="p2",
                consumer="p2_threat_modeling/invariants.json#jev.templateGate")
    return r if r else None


def ask_actor_questions(repo: Path | None, actors: dict,
                        output_dir: Path | None) -> dict:
    """``{actor name: JevResult}``, one request per actor. ``{}`` with the model off.

    Each request carries every power of the actor: a Noul "is this a member
    reference", a Score of its reach, and one Noul "is this actor corroborated
    by the code". The state is the actor record and the bodies of its
    enforcing modifiers and of its powers. (#3821)
    """
    from audit_core import jev
    from audit_core.jev import Noul, Score
    from audit_core.jev_questions import bodies

    if not jev.enabled():
        return {}
    names: list[str] = []
    reqs: list[tuple] = []
    for actor in actors.get("actors") or []:
        if not isinstance(actor, dict) or not str(actor.get("name") or "").strip():
            continue
        name = str(actor["name"])
        powers = [str(p) for p in actor.get("powers") or []]
        guards = [str(v) for v in (actor.get("enforcedBy") or {}).values() if str(v).strip()]
        state = {
            "actor": {k: actor.get(k) for k in ("name", "enforcedBy", "powers",
                                                 "instant", "timelocked") if k in actor},
            "modifiers": bodies(repo, guards),
            "powerBodies": bodies(repo, [normalise_power(p) for p in powers]),
        }
        qs: dict = {"corroborated": Noul(
            f"Is the actor {name!r} corroborated by the code: a modifier, a "
            f"role, or a stored address that an access check actually reads?")}
        for i, p in enumerate(powers):
            qs[f"member_{i}"] = Noul(
                f"Is {p!r} a reference to a function or member {name} can call, "
                f"rather than a sentence describing the actor?")
            qs[f"risk_{i}"] = Score(
                f"How much can {name} reach by calling {p!r}?",
                ("nothing of value", "a pause, freeze or removal",
                 "funds: withdraw, transfer, mint, burn or fees",
                 "the price, rate or oracle every valuation uses",
                 "the implementation: an upgrade or proxy authority"))
        names.append(name)
        reqs.append((state, qs, f"p2_threat_modeling/invariants.json#authorization[{name}]"))
    results = jev.ask_many(reqs, output_dir=output_dir, phase="p2")
    return {n: r for n, r in zip(names, results, strict=True) if r}


def _expression_pairs(invariants: Invariants) -> list[InvariantEntry]:
    return [e for bucket in (invariants.accounting, invariants.authorization,
                             invariants.lifecycle, invariants.economic)
            for e in bucket if e.expression.strip()]


#: Pairs per request for the expression validator; keeps one state well under
#: the cap even with long descriptions.
_VALIDATE_CHUNK = 40


def validate_expressions(invariants: Invariants, repo: Path | None,
                         output_dir: Path | None) -> None:
    """Annotate each expression with "does it state its description?". (#3828)

    Validator only: an expression is never written, rewritten or dropped here.
    A confident no adds a mismatch note beside the token-overlap check, which
    is kept as ``heuristicValue``.
    """
    from audit_core import jev
    from audit_core.jev_questions import expression_question, signatures

    if not jev.enabled():
        return
    entries = _expression_pairs(invariants)
    if not entries:
        return
    decls = signatures(repo, limit=200)
    chunks = [entries[i:i + _VALIDATE_CHUNK] for i in range(0, len(entries), _VALIDATE_CHUNK)]
    reqs = []
    for chunk in chunks:
        state: dict = {"pairs": [{"id": e.id, "description": e.description,
                            "expression": e.expression} for e in chunk],
                 "declarations": decls}
        qs = {f"expr_{i}": expression_question(e.description, e.expression)
              for i, e in enumerate(chunk)}
        reqs.append((state, qs, {f"expr_{i}": f"p2_threat_modeling/invariants.json#{e.id}.jev.expressionMatches"
                                 for i, e in enumerate(chunk)}))
    for chunk, r in zip(chunks, jev.ask_many(reqs, output_dir=output_dir, phase="p2"), strict=True):
        for i, e in enumerate(chunk):
            a = r.get(f"expr_{i}")
            if a is None:
                continue
            verdict = jev.noul_state(a)
            heuristic = ("consistent" if e.category == "lifecycle"
                         and not _lifecycle_expression_mismatch(e) else "not-checked")
            rec = a.record(state=verdict, heuristicValue=heuristic)
            if verdict == "no":
                rec["note"] = (
                    "the typed model reads this expression as not stating its "
                    "description. The expression is kept; check it before a "
                    "pass is read as evidence for the description")
            e.jev["expressionMatches"] = rec


def _jev_corroborated(answers: object, heuristic: bool) -> tuple[bool, dict]:
    from audit_core import jev

    a = answers.get("corroborated")  # type: ignore[attr-defined]
    if a is None:
        return heuristic, {}
    state = jev.noul_state(a)
    decided = heuristic if state == "unknown" else state == "yes"
    return decided, {"corroborated": a.record(state=state, heuristicValue=heuristic)}


def _jev_member(answers: object, index: int, heuristic: bool) -> tuple[bool, dict]:
    from audit_core import jev

    a = answers.get(f"member_{index}")  # type: ignore[attr-defined]
    if a is None:
        return heuristic, {}
    state = jev.noul_state(a)
    decided = heuristic if state == "unknown" else state == "yes"
    return decided, a.record(state=state, heuristicValue=heuristic)


def _jev_rank(answers: object, powers: list, index_of: dict[str, int],
              power_jev: dict[str, dict]) -> list:
    """*powers* ordered by the risk Score, the keyword rank as tie-break. (#3821)

    A power the model did not score keeps its keyword rank and sorts after
    every scored one of the same level, so a missing answer never promotes it.
    """
    scored: dict[str, float] = {}
    for p in powers:
        a = answers.get(f"risk_{index_of.get(str(p), -1)}")  # type: ignore[attr-defined]
        if a is None:
            continue
        scored[str(p)] = float(a.value)
        power_jev.setdefault(str(p), {})["powerRisk"] = a.record(
            heuristicValue=power_risk_rank(p))
    if not scored:
        return powers
    return sorted(powers, key=lambda p: (-scored.get(str(p), -1.0),
                                         -power_risk_rank(p)))


def _stamp_template_gate(gate: dict, accounting: list, economic: list,
                         extra: dict) -> None:
    """Carry each template block's decision onto its entries and the artifact."""
    block_of = {
        "acc-1": "erc4626", "acc-2": "erc4626", "acc-3": "erc4626",
        "acc-round-deposit": "erc4626", "acc-round-withdraw": "erc4626",
        "acc-round-mint": "erc4626", "acc-round-redeem": "erc4626",
        "acc-shares-backed": "vault-shares", "acc-shares-supply": "vault-shares",
        "acc-shares-rounding": "vault-shares", "acc-4": "lending",
        "acc-5": "lending", "acc-round-liquidation": "lending",
        "econ-share-price": "share-price",
    }
    for e in [*accounting, *economic]:
        block = block_of.get(e.id)
        if block in gate:
            e.jev["templateGate"] = gate[block]
    extra["templateGate"] = gate
    rejected = [
        {"block": b, "probability": r["probability"], "decisionId": r["decisionId"],
         "question": TEMPLATE_PRECONDITIONS[b]}
        for b, r in gate.items()
        if not r["instantiated"] and r["heuristicValue"]
    ]
    if rejected:
        extra["rejectedTemplates"] = rejected


def _extract_invariants(
    fingerprint: dict,
    value_flow: dict,
    actors: dict,
    threat_model: dict,
    attack_surface: dict | None = None,
    *,
    jev_gate: object = None,
    jev_actors: dict | None = None,
) -> Invariants:
    """Extract formal invariants from threat model and fingerprint data.

    *jev_gate* and *jev_actors* are the typed answers from
    :func:`ask_template_gate` and :func:`ask_actor_questions`; absent, the
    extraction is the heuristic one. (#3815, #3821)
    """
    attack_surface = attack_surface or {}
    gate_record: dict = {}
    jev_extra: dict = {}
    accounting: list[InvariantEntry] = []
    authorization: list[InvariantEntry] = []
    lifecycle: list[InvariantEntry] = []
    economic: list[InvariantEntry] = []

    category = (fingerprint.get("category") or "").lower()
    ercs = [e.lower() for e in fingerprint.get("ercsDetected", [])]

    # Accounting invariants.
    #
    # Gated on the ERC, never on a category substring. `or "vault" in category`
    # admitted targets with no 4626 surface at all into a block that then
    # asserts 4626 semantics: an index/basket protocol described as "vault" —
    # the nearest taxonomy key it had before #3407 — took 7 of its 25
    # invariants as 4626 boilerplate, one of them carrying a pre-populated
    # expression naming `convertToAssets` and `totalAssets`, which the target
    # does not have. `design_model_check` then harvested those two names out of
    # the expression and emitted `[](convertToAssets >= totalSupply)`, a formula
    # over symbols with no referent. One category substring, a contaminated spec
    # and a contaminated formal model. (#3410)
    is_erc4626 = any("4626" in e for e in ercs)
    has_4626_surface = is_erc4626
    # The heuristic gates stay exactly as they were; the typed answer decides
    # only when it is confident, and an unsure one falls back. (#3815)
    is_erc4626 = _gate(jev_gate, "erc4626", is_erc4626, gate_record)
    is_vault_class = "vault" in category
    if jev_gate:
        use_vault = _gate(jev_gate, "vault-shares",
                          is_vault_class and not has_4626_surface,
                          gate_record) and not is_erc4626
    else:
        use_vault = is_vault_class
    if is_erc4626:
        accounting.extend(_template([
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
                # EIP-4626: withdraw(assets) takes assets as the exact input; the
                # vault-favoring rounding is on the SHARES burned, which
                # previewWithdraw rounds UP. The old "assets rounded DOWN" both
                # asserted a rounding that doesn't exist and dropped the real one
                # (a previewWithdraw that rounds shares DOWN is the exploitable
                # "withdraw more value than you burn" bug).
                id="acc-round-withdraw",
                description="withdraw: shares rounded UP (favor vault)",
                category="accounting",
                related=["withdraw", "previewWithdraw"],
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
        ]))
    elif use_vault:
        # A category of "vault" without the ERC still says something real —
        # there are shares and there is backing — so it contributes the generic
        # share-accounting properties, written against no API in particular.
        # A reviewer (or the p2E expression pass) binds them to the members this
        # target actually has, which is what the 4626 block presumed. (#3410)
        accounting.extend(_template([
            InvariantEntry(
                id="acc-shares-backed",
                description=(
                    "Every share outstanding is backed: the assets the "
                    "contract custodies are at least the assets its share "
                    "ledger claims"),
                category="accounting",
                related=["deposit", "withdraw", "shares"],
            ),
            InvariantEntry(
                id="acc-shares-supply",
                description="sum(balanceOf[user]) == totalSupply",
                category="accounting",
                related=["mint", "burn", "transfer"],
            ),
            InvariantEntry(
                id="acc-shares-rounding",
                description=(
                    "Share/asset conversion rounds in the contract's favour on "
                    "every path, so no sequence of deposit and withdraw is "
                    "profitable in itself"),
                category="accounting",
                related=["deposit", "withdraw", "rounding"],
            ),
        ]))

    if _gate(jev_gate, "lending", "lending" in category, gate_record):
        accounting.extend(_template([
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
        ]))

    # Name the custodian this target actually has. The description used to be a
    # fixed string over `user_claims` and `token`, neither of which is a symbol
    # in any target — so the one accounting invariant p2 emitted was the same
    # sentence on every engagement and bound to nothing. (#3313)
    custody = value_flow.get("valueCustody", {})
    direct = [d for d in (custody.get("direct") or []) if isinstance(d, str)]
    if direct:
        holders = ", ".join(_contract_of(d) for d in direct[:3])
        accounting.append(InvariantEntry(
            id="acc-custody",
            description=(
                f"The value {holders} custodies is always at least the sum of "
                f"the claims its ledgers record against it"),
            category="accounting",
            related=["solvency", *[_contract_of(d) for d in direct[:3]]],
        ))

    # Authorization invariants. The id must fold in the power, not just the
    # actor name — an actor with N powers yields N distinct invariants, and
    # downstream consumers (invariant_harness id-dedup, Scribble/Certora/Halmos
    # id lists) key by id, so a name-only id would collapse them into one.
    truncated: list[str] = []
    # The names the target itself declares — what an actor name is checked
    # against before "Only <role> can …" is asserted about it. (#3642)
    source_names = {
        str(n).lstrip("_").lower()
        for n in (
            [*(fingerprint.get("roles") or []),
             *(fingerprint.get("modifiers") or []),
             *(a.get("name") or "" for a in (actors.get("actors") or [])
               if (a.get("enforcedBy") or {}))]
        )
        if str(n).strip()
    }
    unverified: list[str] = []
    prose_powers: list[str] = []
    for actor in actors.get("actors", []):
        name = actor.get("name") or ""
        powers = actor.get("powers", [])
        enforced = actor.get("enforcedBy") or {}
        name_slug = name.lower().replace(" ", "-")
        corroborated = actor_is_corroborated(actor, threat_model, source_names)
        answers = (jev_actors or {}).get(name)
        actor_jev: dict = {}
        if answers:
            corroborated, actor_jev = _jev_corroborated(answers, corroborated)
        if not corroborated and name:
            unverified.append(name)
        # Prose is a finding ABOUT the actor, not a power it holds. Dropped
        # BEFORE the cap, so an unusable entry cannot displace a real
        # authorization property under `MAX_POWERS_PER_ACTOR`. (#3642, #3568)
        kept: list = []
        index_of: dict[str, int] = {}
        for i, p_raw in enumerate(powers or []):
            index_of.setdefault(str(p_raw), i)
        power_jev: dict[str, dict] = {}
        for p_raw in powers or []:
            member = power_is_member_reference(p_raw)
            if answers:
                member, rec = _jev_member(answers, index_of[str(p_raw)], member)
                if rec:
                    power_jev.setdefault(str(p_raw), {})["memberReference"] = rec
            if member:
                kept.append(p_raw)
            elif str(p_raw).strip():
                prose_powers.append(f"{name}: {str(p_raw)[:60]}")
        # Collapse `f` and `f (contracts/X.sol)` to one property.
        by_norm: dict[str, object] = {}
        for p_raw in kept:
            by_norm.setdefault(normalise_power(p_raw), p_raw)
        powers = rank_powers(list(by_norm.values()))
        if answers:
            powers = _jev_rank(answers, powers, index_of, power_jev)
        if len(powers) > MAX_POWERS_PER_ACTOR:
            dropped = [str(p) for p in powers[MAX_POWERS_PER_ACTOR:]]
            if answers:
                jev_extra.setdefault("cappedPowers", []).extend(
                    {"actor": name, "power": p,
                     **power_jev.get(p, {}).get("powerRisk", {})}
                    for p in dropped)
            # Name the dropped powers, not just the actor and its total: the
            # limitation was honestly declared and still did not let a reader
            # tell that the truncation had taken the interesting half. (#3568)
            truncated.append(
                f"{name} ({len(powers)} powers; no invariant for "
                + ", ".join(dropped[:10])
                + (f" and {len(dropped) - 10} more" if len(dropped) > 10 else "")
                + ")"
            )
        for power in powers[:MAX_POWERS_PER_ACTOR]:
            power_slug = str(power).lower().replace(" ", "-")
            # The enforcing modifier is what makes the property checkable: with
            # it the invariant is "a caller without <modifier> must revert",
            # which is a negative test a generator can write. Without it the
            # entry is prose naming a role and a function and nothing more.
            # A power is normally a string, but some producers emit a
            # structured one; an unhashable dict cannot index `enforcedBy`.
            guard = str(enforced.get(power) or "") if isinstance(power, str) else ""
            related = [name, power] + ([guard] if guard else [])
            authorization.append(InvariantEntry(
                id=f"auth-{name_slug}-{power_slug}",
                description=(
                    f"Only {name} can {power}"
                    + (f", enforced by {guard}" if guard else "")
                    + ("" if corroborated else
                       " (UNVERIFIED ROLE: this name resolves to nothing in "
                       "the target, so the property may be unfalsifiable)")),
                category="authorization",
                # Marked, not dropped. An authorization invariant naming a
                # nonexistent role can never hold and can never be violated,
                # and the tell on the run that exposed this was that it was the
                # only one of 65 with an empty `expression` — the authoring
                # pass could not write a check for a role with nothing to
                # check. Making that visible on the entry beats both silently
                # emitting it and silently deleting it. (#3642)
                confidence="" if corroborated else "low",
                related=related,
                jev={**actor_jev, **power_jev.get(str(power), {})},
            ))
    limits: list[str] = []
    if truncated:
        limits.append(
            f"authorization invariants are capped at {MAX_POWERS_PER_ACTOR} per "
            f"actor, keeping the highest-reach powers first; "
            f"{len(truncated)} actor(s) exceeded it and their remaining "
            f"powers have NO invariant: " + ", ".join(truncated[:8])
            + (" …" if len(truncated) > 8 else "")
        )
    # `coverageLimitation` shipped empty on the run that exposed this, so
    # nothing warned that the authorization tier had been diluted. (#3642)
    if unverified:
        limits.append(
            f"{len(unverified)} actor(s) name a role that resolves to nothing "
            f"in the target ({', '.join(sorted(set(unverified))[:8])}); their "
            f"authorization invariants are marked confidence=low and are "
            f"likely unfalsifiable"
        )
    if prose_powers:
        limits.append(
            f"{len(prose_powers)} 'power' entr(ies) were prose about the actor "
            f"rather than a member it can call, so no invariant was templated "
            f"from them ({'; '.join(prose_powers[:4])})"
        )
    coverage_limitation = ". ".join(limits)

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
        # The isinstance guards only ever type-checked the *container*: a scalar
        # ``entryFunctions: "open"`` reached ``[state] + entries`` and raised
        # ``TypeError: can only concatenate list (not "str") to list``, aborting
        # 2.3 before threat-model.json or invariants.json was written — and short
        # of the crash it char-iterated the name into "[o, p, e]". Coerce the
        # fields themselves, as p4 already does for this artefact. (#2517)
        state = str(ls.get("state") or "") if isinstance(ls, dict) else ""
        entries = _as_str_list(ls.get("entryFunctions")) if isinstance(ls, dict) else []
        exits = _as_str_list(ls.get("exitFunctions")) if isinstance(ls, dict) else []
        # A state with neither an entry nor an exit is not a machine with two
        # missing edges -- it is a state for which NO transition was recovered,
        # so there is nothing here to state an invariant about. The rendered
        # form said so out loud ("entered via [unknown] and exited via [none]")
        # and was emitted anyway; the upstream Q13 gate (#3470) stops the
        # dispatch-tag source of these, and this stops any other producer
        # feeding the same empty shape through. (#3470)
        if not entries and not exits:
            continue
        # A candidate carrying `->` is a transition EDGE that leaked into the
        # state set, not a state. #3604 fixed the producer that wrote one
        # (`Uninitialized -> Initialized`); this keeps any other producer's leak
        # from becoming an invariant, because a pseudo-state has no enum member
        # to bind and every template built over it is unencodable. (#3604)
        if _is_transition_label(state):
            continue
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
        st = str(ts.get("state") or "")
        if _is_transition_label(st):
            continue
        if st:
            lifecycle.append(InvariantEntry(
                id=f"lc-terminal-{st[:20].lower().replace(' ', '-')}",
                description=f"Terminal state '{st}' has no exit transitions: verify not reachable by accident",
                category="lifecycle",
                related=[st],
            ))

    # Economic invariants. Share-price monotonicity is a real property of any
    # share-issuing contract, so unlike the accounting block this one keeps the
    # category half of the gate — it just stops naming `totalAssets` on a target
    # that has no such member. (#3410)
    if _gate(jev_gate, "share-price", is_erc4626 or "vault" in category, gate_record):
        economic.extend(_template([InvariantEntry(
            id="econ-share-price",
            description="Share price is monotonically non-decreasing (absent loss events)",
            category="economic",
            related=(["deposit", "withdraw", "totalAssets"] if is_erc4626
                     else ["deposit", "withdraw", "share-price"]),
        )]))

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

    if gate_record:
        _stamp_template_gate(gate_record, accounting, economic, jev_extra)
    result = Invariants(
        accounting=accounting,
        authorization=authorization,
        lifecycle=lifecycle,
        economic=economic,
        coverageLimitation=coverage_limitation,
        jev=jev_extra,
    )
    _explain_an_empty_spec(result, fingerprint, value_flow, actors, threat_model)
    return result


def _explain_an_empty_spec(
    invariants: Invariants,
    fingerprint: dict,
    value_flow: dict,
    actors: dict,
    threat_model: dict,
) -> None:
    """Say what was READ when every category comes back empty. (#3507)

    An extractor that finds nothing is acceptable. An extractor that finds
    nothing and says nothing about why is not, because the two are
    indistinguishable downstream and the consuming phases treat the empty set as
    ground truth: `prepare_invariant_expressions` reports `tasks: 0` and advises
    "run spec_reconstruction (p2) first", which had already been run,
    successfully, moments earlier — sending the auditor back to the step that
    just silently produced nothing.

    Every rule here derives from a p1 artefact, so an empty result almost always
    means an empty INPUT rather than a property-free protocol. On the reported
    target every in-scope file lived under `gost/test/`, so #3499 had already
    zeroed the p1 producers this reads. A producer whose inputs were emptied by
    an upstream bug is exactly the one that must not report a confident empty.

    The shape to match is `privilege_minimization`'s on the same target: "the
    control-plane scan recorded no actor … This is UNKNOWN about the target's
    privileges."
    """
    if any((invariants.accounting, invariants.authorization,
            invariants.lifecycle, invariants.economic)):
        return
    read = [
        ("fingerprint.json", "ercsDetected",
         len(fingerprint.get("ercsDetected") or [])),
        ("fingerprint.json", "category",
         1 if (fingerprint.get("category") or "") else 0),
        ("value-flow.json", "feeExtractionPoints",
         len(value_flow.get("feeExtractionPoints") or [])),
        ("actors.json", "actors", len(actors.get("actors") or [])),
        ("threat-model.json", "trustBoundaries",
         len(threat_model.get("trustBoundaries") or [])),
    ]
    empty = [f"{art}:{key}" for art, key, count in read if not count]
    detail = ", ".join(f"{art}:{key}={count}" for art, key, count in read)
    note = (
        "no invariant was extracted in any category. Every rule here derives "
        f"from an upstream artefact, and this run read {detail}. "
        + (
            f"The following came back empty: {', '.join(empty)}. Re-run their "
            f"producers (surface_scan, value_flow_scan, control_plane_scan, "
            f"trust_boundaries) and check p1 was not zeroed by a scope "
            f"misclassification (#3499). "
            if empty else
            "The inputs were non-empty, so this target genuinely matched no "
            "extraction rule. "
        )
        + "This is UNKNOWN about the target's properties, NOT a protocol "
        "without invariants. Author them by hand with "
        "apply_invariant_expressions."
    )
    invariants.coverageLimitation = (
        f"{invariants.coverageLimitation} {note}".strip()
        if invariants.coverageLimitation else note
    )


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
) -> tuple[ThreatModel, Invariants]:
    """Phase 2.3 — spec reconstruction.

    Returns a ``(ThreatModel, Invariants)`` tuple with ``flowSpecs``,
    ``specDriftFindings`` populated in the ThreatModel, and invariants
    in the Invariants object.
    """
    _log("starting spec reconstruction")

    framework = (fingerprint.get("framework") or "").lower()
    is_soroban = framework == "soroban"
    category = fingerprint.get("category") or ""

    # Collect entry point names. Guard every item with ``isinstance`` (mirrors
    # the Soroban drift-detector): a list-of-strings ``attack-surface.json`` or a
    # malformed ``abiFingerprints`` entry must be skipped, not crash the phase.
    ep_names: list[str] = []
    for item in attack_surface.get("attackSurface", []):
        if not isinstance(item, dict):
            continue
        target = item.get("target", "")
        if target:
            ep_names.append(target)
    if not is_soroban:
        for af in fingerprint.get("abiFingerprints", []):
            if not isinstance(af, dict):
                continue
            for entry in af.get("recoveredABI", []):
                if not isinstance(entry, dict):
                    continue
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
            fingerprint, value_flow, actors, existing_tm, attack_surface,
            jev_gate=ask_template_gate(repo, fingerprint, output_dir),
            jev_actors=ask_actor_questions(repo, actors, output_dir),
        )
    invariants = _finalise_invariants(invariants, fingerprint, attack_surface)

    # Scribble docgen and Bulloak BTT spec-coverage checks (Solidity only)
    if not skip_tools and not is_soroban:
        tool_dir = output_dir / "spec-tools" if output_dir else repo / "spec-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)

        annotated_flows, scribble_skipped = _run_scribble_docgen(repo, tool_dir)
        drift_findings.extend(_check_scribble_spec_coverage(
            annotated_flows, flow_specs, scribble_skipped,
        ))

        missing_branches = _run_bulloak_check(repo, tool_dir)
        drift_findings.extend(_check_bulloak_spec_coverage(missing_branches, flow_specs))

    # Populate the first-class formal ``expression`` field where derivable, so p5
    # compiles real assertions and p6/p8/coverage can report machine-checked vs
    # descriptive-only invariants. This runs on the deterministic invariant set
    # assembled above; a later LLM merge, when present, is responsible for
    # promoting its own checkable descriptions. (#1308)
    _populate_invariant_expressions(invariants)
    if not is_soroban:
        validate_expressions(invariants, repo, output_dir)

    # BASANOS-224: Crosswalk p1 symbols against engagement_airgap Noesis KB when present
    if output_dir is not None:
        from audit_core.agent_tools.spec_crosswalk import crosswalk_for_spec_reconstruction

        xw = crosswalk_for_spec_reconstruction(repo, output_dir)
        for mis in xw.get("mismatches") or ():
            unit = mis.get("unit") or "units"
            drift_findings.append(SpecDriftFinding(
                layer=f"spec-claim-crosswalk:{mis['docPath']}@{mis['charStart']}:{mis['charEnd']}",
                expected=(
                    f"{mis['specQuantityRaw'] or mis['specValue']} ({mis['specValue']} {unit}) "
                    f"[sha256:{mis['spanSha256'][:16]}]"
                ),
                actual=(
                    f"{mis['symbolName']} = {mis['codeExpression']} "
                    f"({mis['codeValue']} {unit}) at {mis['file']}:{mis['line']}"
                ),
                severity="high",
            ))

    _log(f"flow specs: {len(flow_specs)}, drift findings: {len(drift_findings)}")
    _log(f"invariants: accounting={len(invariants.accounting)}, "
         f"auth={len(invariants.authorization)}, "
         f"lifecycle={len(invariants.lifecycle)}, "
         f"economic={len(invariants.economic)}")

    result = ThreatModel(
        flowSpecs=flow_specs,
        specDriftFindings=drift_findings,
    )

    # Preserve existing fields. ``externalStateDependencies`` belongs here even
    # though 2.3 never computes it: 2.1.3 (environment-audit) is its only
    # producer, and omitting the key meant this fresh ThreatModel re-emitted the
    # dataclass default ``[]`` that both call sites' ``existing.copy();
    # update(to_dict())`` then wrote over 2.1.3's output. The shipped threat
    # model claimed zero external state dependencies, so the renderer dropped the
    # section and boundary-analysis' ``_flag_unvalidated_external_state`` saw an
    # empty list — oracle-manipulation and sandwich surfaces silently never
    # flagged. Matches the sibling producers' tuples (2.1.2 / 2.2 / 2.4). (#2492)
    if existing_tm:
        for key in ("protocol", "date", "auditor", "trustBoundaries",
                     "environmentAssumptions", "externalStateDependencies",
                     "riskClusters", "topBugClasses",
                     "reviewQueue", "traceSpecs", "privilegeMatrix",
                     "hypotheses", "attackTrees", "notes"):
            val = existing_tm.get(key)
            if val is not None:
                setattr(result, key, val)

    lines = [
        "=== Phase 2.3: Spec Reconstruction ===",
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
