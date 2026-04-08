"""
Phase 2.3 — Spec Reconstruction

Reconstructs flow specifications from code-level artefacts, detects
spec drift across documentation layers, and extracts formal invariants.

→ populates ``threat-model.json  flowSpecs[]``, ``specDriftFindings[]``
→ populates ``invariants.json``
"""

from __future__ import annotations

from pathlib import Path

from audit_core.models import (
    FlowSpec,
    Invariants,
    InvariantEntry,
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

    annotations_lower = " ".join(a.lower() for a in annotated_flows)

    for fs in flow_specs:
        flow_lower = fs.flow.lower().replace("_", "")
        # Check if there's any annotation mentioning this flow
        if flow_lower not in annotations_lower:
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
        if not any("admin" in n or "proxy" in n or "upgrade" in n for n in actor_names):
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


# ── invariant extraction ───────────────────────────────────────────────────

def _extract_invariants(
    fingerprint: dict,
    value_flow: dict,
    actors: dict,
    threat_model: dict,
) -> Invariants:
    """Extract formal invariants from threat model and fingerprint data."""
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

    # State machine completeness from attack-surface lifecycle states
    lifecycle_states = threat_model.get("lifecycle", [])
    if not lifecycle_states:
        # Also check if passed as part of attack_surface data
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

    category = fingerprint.get("category", "")

    # Collect entry point names
    ep_names: list[str] = []
    for item in attack_surface.get("attackSurface", []):
        target = item.get("target", "")
        if target:
            ep_names.append(target)
    for af in fingerprint.get("abiFingerprints", []):
        for entry in af.get("recoveredABI", []):
            name = entry.get("name", "")
            if name:
                ep_names.append(name)

    flow_specs = _match_flow_specs(ep_names, category)
    drift_findings = _detect_spec_drift(existing_tm, fingerprint, actors, value_flow)
    invariants = _extract_invariants(fingerprint, value_flow, actors, existing_tm)

    # Scribble docgen and Bulloak BTT spec-coverage checks
    if not skip_tools:
        tool_dir = output_dir / "spec-tools" if output_dir else repo / "spec-tools"
        tool_dir.mkdir(parents=True, exist_ok=True)

        annotated_flows = _run_scribble_docgen(repo, tool_dir)
        drift_findings.extend(_check_scribble_spec_coverage(annotated_flows, flow_specs))

        missing_branches = _run_bulloak_check(repo, tool_dir)
        drift_findings.extend(_check_bulloak_spec_coverage(missing_branches, flow_specs))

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
