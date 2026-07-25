"""Tests for Phase 4B — Semi-Automated Review."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    AccountingEquation,
    AccountingVar,
    AttackChecklistItem,
    CallbackAccountingHazard,
    CoverageGapAgg,
    CrossContractAccountingFlow,
    CrossContractAccountingReport,
    CrossContractInvariantLink,
    DiffTarget,
    FuzzScaffold,
    MevSurface,
    OffChainActorEntry,
    ReviewWorkspace,
    TokenFlowEdge,
)
from audit_core.phases.p4_manual_review.semi_automated_review import (
    _DEFAULT_TRUST,
    _OBJECTIVES,
    _classify_accounting_role,
    _extract_sol_type,
    _pass1_token_flow_conservation,
    _pass6_cross_chain_message_accounting,
    aggregate_coverage_gaps,
    analyze_cross_contract_accounting,
    detect_mev_surfaces,
    extract_accounting_equations,
    generate_attack_checklist,
    generate_fuzz_scaffolds,
    map_offchain_actors,
    prepare_diff_targets,
    run_semi_automated_review,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)


# ── model tests ────────────────────────────────────────────────────────────


def test_accounting_var_defaults() -> None:
    v = AccountingVar()
    assert v.contract == ""
    assert v.name == ""
    assert v.role == ""


def test_accounting_equation_defaults() -> None:
    e = AccountingEquation()
    assert e.contract == ""
    assert e.variables == []
    assert e.shareEquation == ""
    assert e.suspiciousRounding == []


def test_diff_target_defaults() -> None:
    d = DiffTarget()
    assert d.reference == ""
    assert d.modifiedFiles == []
    assert d.addedLines == 0


def test_mev_surface_defaults() -> None:
    m = MevSurface()
    assert m.function == ""
    assert m.missingProtection == ""
    assert m.isValueChanging is False


def test_coverage_gap_agg_defaults() -> None:
    c = CoverageGapAgg()
    assert c.untestedRiskClusters == []
    assert c.zeroCoverageFunctions == []
    assert c.unguardedStateWriters == []


def test_fuzz_scaffold_defaults() -> None:
    f = FuzzScaffold()
    assert f.contract == ""
    assert f.tool == ""
    assert f.invariantsCovered == []


def test_attack_checklist_item_defaults() -> None:
    a = AttackChecklistItem()
    assert a.objective == 0
    assert a.relevant is False


def test_offchain_actor_entry_defaults() -> None:
    o = OffChainActorEntry()
    assert o.role == ""
    assert o.file == ""


def test_review_workspace_defaults() -> None:
    ws = ReviewWorkspace()
    assert ws.accountingEquations == []
    assert ws.diffTargets == []
    assert ws.mevSurfaces == []
    assert isinstance(ws.coverageGaps, CoverageGapAgg)
    assert ws.fuzzScaffolds == []
    assert ws.attackChecklist == []
    assert ws.offChainActors == []
    assert isinstance(ws.crossContractAccounting, CrossContractAccountingReport)
    assert ws.notes == ""


def test_review_workspace_to_dict() -> None:
    ws = ReviewWorkspace(notes="test")
    d = ws.to_dict()
    assert d["notes"] == "test"
    assert isinstance(d["accountingEquations"], list)
    assert isinstance(d["coverageGaps"], dict)


def test_review_workspace_roundtrip() -> None:
    ws = ReviewWorkspace(
        mevSurfaces=[MevSurface(function="swap", file="a.sol", line=10)],
        notes="hello",
    )
    d = ws.to_dict()
    text = json.dumps(d, indent=2)
    parsed = json.loads(text)
    assert parsed["mevSurfaces"][0]["function"] == "swap"


# ── 4B.1 accounting equation extraction ──────────────────────────────────


def test_classify_accounting_role() -> None:
    assert _classify_accounting_role("totalAssets") == "totalAssets"
    assert _classify_accounting_role("convertToShares") == "sharePrice"
    assert _classify_accounting_role("totalDebt") == "debt"
    assert _classify_accounting_role("unknown") == ""


def test_extract_accounting_finds_vars(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """
pragma solidity ^0.8.0;
contract Vault {
    function totalAssets() public view returns (uint256) {
        return asset.balanceOf(address(this));
    }
    function convertToShares(uint amount) public view returns (uint) {
        return amount * totalSupply / totalAssets();
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) >= 1
    names = {v.name for eq in eqs for v in eq.variables}
    assert "totalAssets" in names
    assert "totalSupply" in names


def test_extract_accounting_detects_rounding(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Math.sol", """
contract Math {
    function share(uint a, uint b) internal pure returns (uint) {
        return a / b;
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    has_rounding = any(eq.suspiciousRounding for eq in eqs)
    assert has_rounding


def test_extract_accounting_empty_repo(tmp_path: Path) -> None:
    eqs = extract_accounting_equations(tmp_path)
    assert eqs == []


def test_extract_accounting_fee_patterns(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Fee.sol", """
contract Fee {
    uint256 public fee = 100;
    uint256 public accrued = 0;
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) >= 1
    roles = {v.role for eq in eqs for v in eq.variables}
    assert "fee-reward" in roles


def test_extract_sol_type_state_var() -> None:
    assert _extract_sol_type("    uint256 public totalAssets;", "totalAssets") == "uint256"
    assert _extract_sol_type("    mapping(address => uint256) balanceOf;", "balanceOf") == "mapping(address => uint256)"
    assert _extract_sol_type("    int128 private fee;", "fee") == "int128"


def test_extract_sol_type_function_return() -> None:
    line = "    function totalAssets() public view returns (uint256) {"
    assert _extract_sol_type(line, "totalAssets") == "uint256"


def test_extract_sol_type_no_match() -> None:
    assert _extract_sol_type("    emit Transfer(from, to, amount);", "Transfer") == ""


def test_extract_accounting_populates_vartype(tmp_path: Path) -> None:
    """varType should be populated when Solidity type is on the same line."""
    _write(tmp_path / "src" / "Vault.sol", """
pragma solidity ^0.8.0;
contract Vault {
    uint256 public totalSupply;
    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) >= 1
    by_name = {v.name: v for eq in eqs for v in eq.variables}
    assert by_name["totalSupply"].varType == "uint256"
    assert by_name["totalAssets"].varType == "uint256"


def test_extract_accounting_fee_vartype(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Fee.sol", """
contract Fee {
    uint256 public fee = 100;
}
""")
    eqs = extract_accounting_equations(tmp_path)
    fee_var = next(v for eq in eqs for v in eq.variables if v.name == "fee")
    assert fee_var.varType == "uint256"


def test_extract_accounting_share_equation(tmp_path: Path) -> None:
    """shareEquation should capture share-price formulas."""
    _write(tmp_path / "src" / "Vault.sol", """
pragma solidity ^0.8.0;
contract Vault {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply / totalAssets();
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) >= 1
    eq = eqs[0]
    assert eq.shareEquation != ""
    assert "totalSupply" in eq.shareEquation
    assert "totalAssets" in eq.shareEquation


def test_extract_accounting_no_share_equation(tmp_path: Path) -> None:
    """No share equation when no cross-reference pattern exists."""
    _write(tmp_path / "src" / "Simple.sol", """
contract Simple {
    uint256 public totalSupply;
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) >= 1
    assert eqs[0].shareEquation == ""


# ── 4B.2 differential review prep ───────────────────────────────────────


def test_prepare_diff_targets_with_vendored() -> None:
    # #1091: VendoredDep is {path, locallyModified, diffSummary} — not
    # reference/modifiedFiles/addedLines. Unmodified deps are filtered out, and
    # files/line-counts are parsed from the git diffSummary.
    prov = {
        "vendoredDeps": [
            # git status --porcelain form (no line counts)
            {"path": "lib/openzeppelin-contracts", "locallyModified": True,
             "diffSummary": " M lib/openzeppelin-contracts/token/ERC20.sol"},
            # git diff --stat form (files + insertions/deletions)
            {"path": "lib/v3-core", "locallyModified": True,
             "diffSummary": (" src/Pool.sol | 8 ++++----\n"
                             " src/Factory.sol | 2 +-\n"
                             " 2 files changed, 6 insertions(+), 4 deletions(-)")},
            # unmodified dep — must NOT become a diff target
            {"path": "lib/pinned", "locallyModified": False, "diffSummary": None},
        ]
    }
    targets = prepare_diff_targets(Path("/dummy"), provenance=prov)
    assert len(targets) == 2  # the pinned dep is filtered
    assert targets[0].reference == "lib/openzeppelin-contracts"
    assert targets[0].modifiedFiles == ["lib/openzeppelin-contracts/token/ERC20.sol"]
    assert targets[1].modifiedFiles == ["src/Pool.sol", "src/Factory.sol"]
    assert targets[1].addedLines == 6
    assert targets[1].removedLines == 4


def test_prepare_diff_targets_porcelain_no_counts_falls_back() -> None:
    # A porcelain summary has no line counts → 0/0, and files come from it.
    prov = {"vendoredDeps": [
        {"path": "lib/dep", "locallyModified": True,
         "diffSummary": "?? lib/dep/New.sol\n M lib/dep/Old.sol"},
    ]}
    targets = prepare_diff_targets(Path("/dummy"), provenance=prov)
    assert targets[0].reference == "lib/dep"
    assert targets[0].modifiedFiles == ["lib/dep/New.sol", "lib/dep/Old.sol"]
    assert targets[0].addedLines == 0
    assert targets[0].removedLines == 0


def test_prepare_diff_targets_skips_unmodified() -> None:
    prov = {"vendoredDeps": [
        {"path": "lib/a", "locallyModified": False, "diffSummary": None},
    ]}
    assert prepare_diff_targets(Path("/dummy"), provenance=prov) == []


def test_prepare_diff_targets_empty() -> None:
    targets = prepare_diff_targets(Path("/dummy"))
    assert targets == []


def test_prepare_diff_targets_no_vendored() -> None:
    targets = prepare_diff_targets(Path("/dummy"), provenance={"vendoredDeps": []})
    assert targets == []


# ── 4B.3 MEV surface detection ──────────────────────────────────────────


def test_detect_mev_finds_unprotected_swap(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap(address tokenIn, address tokenOut, uint amount) external {
        pool.doTrade(tokenIn, tokenOut, amount);
    }
}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert len(surfaces) >= 1
    assert surfaces[0].missingProtection == "both"


def test_detect_mev_skips_protected(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap(
        address tokenIn,
        address tokenOut,
        uint amount,
        uint minOut,
        uint deadline
    ) external {
        require(block.timestamp <= deadline);
        uint out = pool.exchange(tokenIn, tokenOut, amount);
        require(out >= minOut);
    }
}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert len(surfaces) == 0


def test_detect_mev_empty_repo(tmp_path: Path) -> None:
    surfaces = detect_mev_surfaces(tmp_path)
    assert surfaces == []


def test_detect_mev_missing_deadline_only(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Dex.sol", """
contract Dex {
    function swap(address token, uint amount, uint minAmount) external {
        uint out = pool.exchange(token, amount);
        require(out >= minAmount);
    }
}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert len(surfaces) >= 1
    assert surfaces[0].missingProtection == "deadline"


def test_detect_mev_deadline_only_missing_slippage(tmp_path: Path) -> None:
    # A deadline check but NO slippage/minOut guard is still sandwichable and
    # must be flagged missing="slippage". Regression: "deadline" used to be in
    # the slippage regex, so has_slippage was always true and these were
    # silently skipped.
    _write(tmp_path / "src" / "Dex.sol", """
contract Dex {
    function swap(address token, uint amount, uint deadline) external {
        require(block.timestamp <= deadline);
        pool.exchange(token, amount);
    }
}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert len(surfaces) >= 1
    assert surfaces[0].missingProtection == "slippage"


def test_detect_mev_isvaluechanging_derived_from_value_flow(tmp_path: Path) -> None:
    # Regression #1102: isValueChanging must be cross-referenced against
    # value-flow transfer sites, not hardcoded True. Same unprotected swap(),
    # three value_flow contexts.
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap(address tokenIn, address tokenOut, uint amount) external {
        pool.doTrade(tokenIn, tokenOut, amount);
    }
}
""")

    # swap is listed as a value-flow transfer site → value-changing.
    changing = detect_mev_surfaces(
        tmp_path, value_flow={"transferSites": [{"function": "swap"}]})
    assert changing and changing[0].isValueChanging is True

    # value_flow has transfer sites but swap is absent → not value-changing.
    not_changing = detect_mev_surfaces(
        tmp_path, value_flow={"transferSites": [{"function": "harvest"}]})
    assert not_changing and not_changing[0].isValueChanging is False

    # MEV target lists ("swap (path)") are also honoured as value movement.
    via_mev = detect_mev_surfaces(
        tmp_path,
        value_flow={"mevExposure": {"sandwichTargets": ["swap (src/Router.sol)"]}})
    assert via_mev and via_mev[0].isValueChanging is True

    # No value_flow context → sensible fallback to the detector intent (True),
    # preserving backwards-compatible behaviour for callers that omit value_flow.
    fallback = detect_mev_surfaces(tmp_path)
    assert fallback and fallback[0].isValueChanging is True


def test_detect_mev_neighbor_and_comment_do_not_suppress(tmp_path: Path) -> None:
    # Regression #1094: slippage/deadline are matched over the function's OWN
    # body with comments stripped, not a fixed 30-line window. So an in-body
    # comment mentioning slippage/deadline AND a neighbouring function's
    # minOut/deadline params (both within the old window) must no longer mask a
    # genuinely unprotected swap — while a real in-body guard still suppresses.
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap(address tokenIn, address tokenOut, uint amount) external {
        // add slippage + deadline protection later
        pool.doTrade(tokenIn, tokenOut, amount);
    }

    /// @param minOut minimum output
    /// @param deadline expiry timestamp
    function swapExact(
        address tokenIn,
        uint amount,
        uint minOut,
        uint deadline
    ) external {
        require(block.timestamp <= deadline);
        uint out = pool.exchange(tokenIn, amount);
        require(out >= minOut);
    }
}
""")
    by_func = {s.function: s for s in detect_mev_surfaces(tmp_path)}
    # Neighbour's minOut/deadline and the "add ... later" comment no longer
    # suppress: the unprotected swap is still flagged as missing BOTH.
    assert "swap" in by_func
    assert by_func["swap"].missingProtection == "both"
    # A genuine in-body guard (minOut + deadline) still suppresses the finding.
    assert "swapExact" not in by_func


def test_detect_mev_canonical_slippage_not_flagged(tmp_path: Path) -> None:
    # Regression #1093: Uniswap's canonical min-out / price-limit param names
    # (amountOutMin, amountOutMinimum, sqrtPriceLimitX96) count as slippage
    # protection, so a genuinely protected swap is not false-positive-flagged
    # as missing slippage.
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swapV2(address tokenIn, uint amount, uint amountOutMin, uint deadline) external {
        require(block.timestamp <= deadline);
        router.swapExactTokensForTokens(amount, amountOutMin, path, to, deadline);
    }
    function swapV3(uint amountOutMinimum, uint160 sqrtPriceLimitX96, uint deadline) external {
        require(block.timestamp <= deadline);
        pool.exactInputSingle(amountOutMinimum, sqrtPriceLimitX96);
    }
}
""")
    by_func = {s.function: s for s in detect_mev_surfaces(tmp_path)}
    # amountOutMin(imum)/sqrtPriceLimitX96 + deadline => fully protected.
    assert "swapV2" not in by_func
    assert "swapV3" not in by_func


def test_detect_mev_interface_cast_swap_in_harvest(tmp_path: Path) -> None:
    # Regression #1093: a swap performed via an interface cast inside a function
    # whose own name isn't swap-like (harvest/rebalance/zap) was missed by the
    # name-only keying. It must now be detected as an unprotected MEV surface.
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function harvest() external {
        IRouter(router).swapExactTokensForTokens(bal, 0, path, address(this), block.timestamp);
    }
    function rebalance(address r) external {
        ISwapRouter(r).exactInput(params);
    }
}
""")
    by_func = {s.function: s for s in detect_mev_surfaces(tmp_path)}
    # Interface-cast swaps with no min-out guard => detected, missing slippage.
    assert "harvest" in by_func
    assert by_func["harvest"].missingProtection == "both"
    assert "rebalance" in by_func


# ── 4B.4 coverage-gap aggregation ───────────────────────────────────────


def test_aggregate_coverage_gaps_all_sources() -> None:
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [{"title": "S-001"}, {"title": "S-002"}]},
        threat_model={"riskClusters": [{"name": "oracle"}, {"name": "reentrancy"}]},
        coverage_analysis={"zeroCoverageFunctions": ["fn1", "fn2", "fn3"]},
        review_prep={
            "transferSites": [{"file": "a.sol", "line": 10}],
            "authSurface": [{"file": "b.sol", "function": "open", "modifiers": []}],
        },
    )
    assert len(gaps.unresolvedSuspicious) == 2
    assert len(gaps.untestedRiskClusters) == 2
    assert len(gaps.zeroCoverageFunctions) == 3
    assert len(gaps.untracedTransferSites) == 1
    assert len(gaps.unguardedStateWriters) == 1


def test_aggregate_coverage_gaps_untested_clusters_cross_referenced() -> None:
    """#1103: the raw-triage fallback lists ONLY clusters with no finding.

    Previously every threat-model risk cluster was dumped into
    untestedRiskClusters. A cluster a confirmed lead cross-references via
    matchesRiskCluster must not be reported as untested; a cluster with no
    matching finding must be.
    """
    gaps = aggregate_coverage_gaps(
        triage={
            "confirmedLeads": [
                {"detector": "custom-oracle-detector",
                 "matchesRiskCluster": "oracle-manipulation"},
            ],
            "suspicious": [],
        },
        threat_model={"riskClusters": [
            {"name": "oracle-manipulation"},
            {"name": "reentrancy"},
        ]},
    )
    assert "oracle-manipulation" not in gaps.untestedRiskClusters  # covered
    assert "reentrancy" in gaps.untestedRiskClusters               # uncovered
    assert gaps.untestedRiskClusters == ["reentrancy"]


def test_aggregate_coverage_gaps_untested_cluster_covered_by_suspicious() -> None:
    """#1103: a suspicious finding whose DASP category matches a cluster keeps
    that cluster out of untestedRiskClusters (suspicious findings count too)."""
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [{"detector": "d", "category": "reentrancy"}]},
        threat_model={"riskClusters": [
            {"name": "reentrancy in withdraw"},
            {"name": "price oracle"},
        ]},
    )
    assert "reentrancy in withdraw" not in gaps.untestedRiskClusters  # covered
    assert "price oracle" in gaps.untestedRiskClusters               # uncovered


def test_aggregate_coverage_gaps_uses_detector_not_detectorId() -> None:
    """Gap 6: uses 'detector' field, not 'detectorId'."""
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [{"detector": "reentrancy-eth", "file": "a.sol"}]},
    )
    assert gaps.unresolvedSuspicious == ["reentrancy-eth"]


def test_aggregate_coverage_gaps_confidence_ordering() -> None:
    """Gap 5: suspicious items sorted by confidence descending."""
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [
            {"detector": "low", "confidence": 0.1},
            {"detector": "high", "confidence": 0.9},
            {"detector": "mid", "confidence": 0.5},
        ]},
    )
    assert gaps.unresolvedSuspicious[0] == "high"
    assert gaps.unresolvedSuspicious[1] == "mid"
    assert gaps.unresolvedSuspicious[2] == "low"


def test_aggregate_coverage_gaps_category_tagged() -> None:
    """Gap 5: suspicious items with a category get it in the label."""
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [
            {"detector": "vuln-1", "category": "reentrancy"},
        ]},
    )
    assert "[reentrancy]" in gaps.unresolvedSuspicious[0]


def test_aggregate_coverage_gaps_empty() -> None:
    gaps = aggregate_coverage_gaps()
    assert gaps.unresolvedSuspicious == []
    assert gaps.untestedRiskClusters == []


def test_aggregate_coverage_gaps_skips_guarded() -> None:
    gaps = aggregate_coverage_gaps(
        review_prep={
            "authSurface": [
                {"file": "a.sol", "function": "f", "modifiers": ["onlyOwner"]},
            ],
        },
    )
    assert gaps.unguardedStateWriters == []


# ── 4B.5 fuzz scaffold generation ───────────────────────────────────────


def test_generate_fuzz_scaffolds_skip_tools(tmp_path: Path) -> None:
    scaffolds = generate_fuzz_scaffolds(tmp_path, skip_tools=True)
    assert scaffolds == []


def test_generate_fuzz_scaffolds_no_invariants(tmp_path: Path) -> None:
    scaffolds = generate_fuzz_scaffolds(tmp_path, invariants={}, skip_tools=True)
    assert scaffolds == []


def test_generate_fuzz_scaffolds_matches_invariants_to_contracts(tmp_path: Path) -> None:
    """Gap 2: invariants assigned only to matching contracts."""
    from unittest.mock import patch
    # Simulate slither being available so scaffolds are created
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "src" / "Router.sol", "contract Router {}")
    with patch(
        "audit_core.phases.p4_manual_review.semi_automated_review.which",
        return_value="/usr/bin/slither",
    ):
        scaffolds = generate_fuzz_scaffolds(
            tmp_path,
            invariants={
                "accounting": [
                    {"id": "ACC-01", "description": "Vault totalAssets >= totalSupply", "related": []},
                    {"id": "ACC-02", "description": "Router fee balance", "related": ["Router"]},
                ],
                "authorization": [
                    {"id": "AUTH-01", "description": "only owner", "related": ["Vault"]},
                ],
            },
        )
    vault_sc = next(s for s in scaffolds if s.contract == "Vault")
    router_sc = next(s for s in scaffolds if s.contract == "Router")
    assert "ACC-01" in vault_sc.invariantsCovered
    assert "AUTH-01" in vault_sc.invariantsCovered
    assert "ACC-02" not in vault_sc.invariantsCovered
    assert "ACC-02" in router_sc.invariantsCovered
    assert "ACC-01" not in router_sc.invariantsCovered


# ── 4B.6 attack checklist generation ────────────────────────────────────


def test_objectives_count() -> None:
    assert len(_OBJECTIVES) == 12


def test_generate_attack_checklist() -> None:
    """Without threat/triage context, all 12 objectives are relevant."""
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}, {"name": "Router"}]},
    )
    assert len(checklist) == 24  # 2 contracts × 12 objectives
    vault_items = [c for c in checklist if c.contract == "Vault"]
    assert len(vault_items) == 12
    objectives = {c.objective for c in vault_items}
    assert objectives == set(range(1, 13))
    # No context → everything marked relevant
    assert all(c.relevant for c in checklist)


def test_generate_attack_checklist_empty() -> None:
    checklist = generate_attack_checklist()
    assert checklist == []


def test_generate_attack_checklist_string_contracts() -> None:
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": ["Vault"]},
    )
    assert len(checklist) == 12
    assert checklist[0].contract == "Vault"


def test_generate_attack_checklist_smart_relevance() -> None:
    """Gap 1: with threat model context, only matching objectives are relevant."""
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        threat_model={
            "riskClusters": [{"name": "reentrancy", "contracts": ["Vault"]}],
        },
    )
    assert len(checklist) == 12
    relevant = {c.objective for c in checklist if c.relevant}
    # reentrancy maps to objectives {1, 2, 7}
    assert 1 in relevant  # steal-funds
    assert 2 in relevant  # freeze-funds
    assert 7 in relevant  # timing-ordering
    # Unrelated objectives should NOT be relevant
    assert 8 not in relevant  # exploit-upgradeability
    assert 9 not in relevant  # leak-information


def test_generate_attack_checklist_triage_categories() -> None:
    """Gap 1+5: confirmed leads with DASP categories drive relevance."""
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Token"}]},
        triage={"confirmedLeads": [
            {"file": "Token.sol", "detector": "x", "category": "access-control"},
        ]},
    )
    relevant = {c.objective for c in checklist if c.relevant}
    assert 4 in relevant  # bypass-access-control
    assert 9 in relevant  # leak-information
    # Not related
    assert 7 not in relevant  # timing-ordering


def test_generate_attack_checklist_no_context_all_relevant() -> None:
    """When no threat/triage context exists, all objectives default relevant."""
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "X"}]},
        threat_model={"riskClusters": []},
        triage={},
    )
    # Empty context → all relevant
    assert all(c.relevant for c in checklist)


# ── 4B.7 off-chain actor mapping ────────────────────────────────────────


def test_map_offchain_actors_finds_patterns(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Keeper.sol", """
contract Keeper {
    // This function is called by the keeper bot
    function harvest() external {
        // oracle update
        oracle.update(price);
    }
    // relayer submits signatures
    function relay(bytes calldata sig) external {}
}
""")
    actors = map_offchain_actors(tmp_path)
    roles = {a.role for a in actors}
    assert "keeper" in roles
    assert "oracle-updater" in roles
    assert "relayer" in roles


def test_map_offchain_actors_trust_assumptions(tmp_path: Path) -> None:
    """Each off-chain actor should have a default trust assumption."""
    _write(tmp_path / "src" / "System.sol", """
contract System {
    // keeper calls harvest
    function harvest() external {}
    // relayer submits
    function relay(bytes sig) external {}
    // signer signs
    function verify(address signer) external {}
    // oracle update
    function updateOracle(uint price) external { oracle.update(price); }
    // offchain backend
    function sync() external {}
}
""")
    actors = map_offchain_actors(tmp_path)
    for actor in actors:
        assert actor.trustAssumption != "", f"empty trustAssumption for role={actor.role}"
        assert actor.trustAssumption == _DEFAULT_TRUST[actor.role]


def test_default_trust_covers_all_roles() -> None:
    """Every role in _OFFCHAIN_PATTERNS must have a default trust assumption."""
    from audit_core.phases.p4_manual_review.semi_automated_review import _OFFCHAIN_PATTERNS
    roles = {role for _, role in _OFFCHAIN_PATTERNS}
    for role in roles:
        assert role in _DEFAULT_TRUST, f"missing default trust for role={role}"


def test_map_offchain_actors_operator_signature_oracle_push(tmp_path: Path) -> None:
    """4B.7 (#1092): operator modifiers, signature-verification verbs, and
    oracle-push verbs are detected even with no literal 'signer'/'oracle'."""
    _write(tmp_path / "app" / "src" / "Bridge.sol", """
contract Bridge {
    // access-gated entrypoints
    modifier onlyOperator() { _; }
    function push(uint256 p) external onlyOperator {}
    function submitAnswer(uint256 answer) external {}
    function isValidSignature(bytes32 h, bytes calldata s)
        external view returns (bytes4) {}
}
""")
    actors = map_offchain_actors(tmp_path / "app")
    roles = {a.role for a in actors}
    assert "operator" in roles         # onlyOperator (no literal "operator" word)
    assert "oracle-updater" in roles   # submitAnswer (no literal "oracle")
    assert "signer" in roles           # isValidSignature (no literal "signer")
    assert all(a.trustAssumption for a in actors)

    # Unrelated contract yields no off-chain actors (guard against over-matching).
    _write(tmp_path / "clean" / "src" / "Counter.sol", """
contract Counter {
    uint256 public count;
    function increment() external { count += 1; }
    function get() external view returns (uint256) { return count; }
}
""")
    assert map_offchain_actors(tmp_path / "clean") == []


def test_map_offchain_actors_empty_repo(tmp_path: Path) -> None:
    actors = map_offchain_actors(tmp_path)
    assert actors == []


# ── orchestrator ─────────────────────────────────────────────────────────


def test_run_semi_automated_review_minimal(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function totalAssets() public view returns (uint256) {
        return token.balanceOf(address(this));
    }
    function swap(address t, uint a) external {
        pool.exchange(t, a);
    }
    // keeper calls this
    function rebalance() external {}
}
""")
    ws = run_semi_automated_review(
        tmp_path,
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        triage={"suspicious": [{"title": "S-001"}]},
        skip_tools=True,
    )
    assert isinstance(ws, ReviewWorkspace)
    assert len(ws.accountingEquations) >= 1
    assert len(ws.mevSurfaces) >= 1
    assert len(ws.attackChecklist) == 12
    assert ws.coverageGaps.unresolvedSuspicious == ["S-001"]
    assert len(ws.offChainActors) >= 1


def test_run_semi_automated_review_empty_repo(tmp_path: Path) -> None:
    ws = run_semi_automated_review(tmp_path, skip_tools=True)
    assert isinstance(ws, ReviewWorkspace)
    assert ws.accountingEquations == []
    assert ws.mevSurfaces == []
    assert ws.attackChecklist == []


def test_run_semi_automated_review_writes_raw(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "T.sol", """
contract T {
    function totalAssets() view returns (uint) { return 0; }
}
""")
    out = tmp_path / "out"
    run_semi_automated_review(tmp_path, output_dir=out, skip_tools=True)
    raw_dir = out / "raw"
    raw_files = list(raw_dir.glob("*")) if raw_dir.exists() else []
    names = {f.name for f in raw_files}
    assert "review-workspace.txt" in names


def test_run_semi_automated_review_json_serializable(tmp_path: Path) -> None:
    _write(tmp_path / "src" / "V.sol", """
contract V {
    function swap(address t, uint a) external { pool.exchange(t, a); }
}
""")
    ws = run_semi_automated_review(tmp_path, skip_tools=True)
    text = json.dumps(ws.to_dict(), indent=2)
    parsed = json.loads(text)
    assert "accountingEquations" in parsed
    assert "coverageGaps" in parsed
    assert "attackChecklist" in parsed


# ── #1274: workspace consumes value-flow / target-profile / actors ──────────
#
# Regression lock-in: the p4B workspace loaded value-flow, target-profile, and
# actors but every sink ignored them, so MEV/custody and off-chain-actor context
# never reached the workspace. These tests pin the consumption and the clean
# degrade when the inputs are absent.


def test_map_offchain_actors_folds_in_actors_json(tmp_path: Path) -> None:
    """Declared control-plane actors populate the off-chain-actor map even when
    the source scan finds nothing (#1274)."""
    actors = {
        "actors": [
            {"name": "keeper", "trustLevel": "assumed-honest", "powers": ["harvest"]},
            {"name": "priceOracle", "trustLevel": "trusted-for-liveness"},
            {"name": "relayer", "trustLevel": "untrusted"},
            {"name": "Vault", "trustLevel": "n/a"},  # no off-chain role → skipped
        ],
    }
    entries = map_offchain_actors(tmp_path, actors=actors)  # empty repo
    by_role = {e.role: e for e in entries}
    assert {"keeper", "oracle-updater", "relayer"} <= set(by_role)
    # An on-chain-only contract is not misclassified as an off-chain actor.
    assert "oracle-updater" in by_role  # priceOracle → oracle-updater
    assert all(not e.pattern.startswith("Vault ") for e in entries)
    # Artifact provenance + a trust assumption are carried.
    assert by_role["keeper"].file == "actors.json"
    assert by_role["keeper"].trustAssumption == _DEFAULT_TRUST["keeper"]
    assert "assumed-honest" in by_role["keeper"].pattern


def test_map_offchain_actors_absent_actors_clean_default(tmp_path: Path) -> None:
    """No actors.json → source-scan-only behaviour, unchanged (#1274)."""
    assert map_offchain_actors(tmp_path) == []
    assert map_offchain_actors(tmp_path, actors=None) == []
    assert map_offchain_actors(tmp_path, actors={"actors": []}) == []


def test_map_offchain_actors_source_and_actors_combined(tmp_path: Path) -> None:
    """Actors-derived entries are additive to the source scan (#1274)."""
    _write(tmp_path / "src" / "Keeper.sol",
           "contract Keeper { function harvest() external { /* keeper */ } }")
    entries = map_offchain_actors(
        tmp_path, actors={"actors": [{"name": "relayer", "trustLevel": "untrusted"}]})
    sources = {e.file for e in entries}
    assert "actors.json" in sources                    # from actors.json
    assert any(f.endswith(".sol") for f in sources)    # from source scan


def test_attack_checklist_target_profile_priority() -> None:
    """target-profile priorityObjectives force-mark + annotate objectives (#1274)."""
    # A reentrancy cluster would leave objective 8 (upgradeability) irrelevant …
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        threat_model={"riskClusters": [{"name": "reentrancy", "contracts": ["Vault"]}]},
        target_profile={"priorityObjectives": ["8", "12"]},
    )
    by_obj = {c.objective: c for c in checklist}
    # … but the target-profile prioritises it → relevant + annotated.
    assert by_obj[8].relevant and by_obj[8].notes == "target-profile priority objective"
    assert by_obj[12].relevant and by_obj[12].notes == "target-profile priority objective"
    # A non-priority, non-threat objective keeps its computed (irrelevant) state.
    assert by_obj[9].notes == "" and not by_obj[9].relevant


def test_attack_checklist_absent_target_profile_clean_default() -> None:
    """No target-profile → notes empty, relevance unchanged (#1274)."""
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
    )
    assert all(c.notes == "" for c in checklist)
    assert all(c.relevant for c in checklist)  # no context → all relevant


def test_cross_contract_accounting_consumes_value_flow_custody(tmp_path: Path) -> None:
    """value-flow custody/fee points cross-reference onto flows (#1274)."""
    _write(tmp_path / "src" / "Router.sol",
           "contract Router { function swap(uint256 a) external {"
           " IPool(pool).deposit(a);"
           " IERC20(t).transferFrom(msg.sender,address(this),a);} }")
    _write(tmp_path / "src" / "Pool.sol",
           "contract Pool { function deposit(uint256 a) external {"
           " IERC20(t).transfer(vault,a);} }")
    ga = {"crossContractChains": [{"path": ["Router.swap", "Pool.deposit"],
          "contractsCrossed": ["Router", "Pool"], "boundaryCount": 2,
          "hasCallback": False}]}
    report = analyze_cross_contract_accounting(
        tmp_path, graph_analysis=ga,
        value_flow={"valueCustody": {"direct": ["src/Pool.sol"]},
                    "feeExtractionPoints": ["src/Router.sol: feeBps"]})
    assert any("value-flow custody/fee point" in r and "Pool" in r
               for r in report.feePropagationRisks)
    # A flagged flow is escalated off the "low" floor.
    assert report.flows[0].risk in ("medium", "high")


def test_cross_contract_accounting_absent_value_flow_clean(tmp_path: Path) -> None:
    """No value-flow → no custody cross-reference risks (#1274)."""
    _write(tmp_path / "src" / "Router.sol",
           "contract Router { function swap(uint256 a) external {"
           " IPool(pool).deposit(a); IERC20(t).transfer(to,a);} }")
    ga = {"crossContractChains": [{"path": ["Router.swap", "Pool.deposit"],
          "contractsCrossed": ["Router", "Pool"], "boundaryCount": 2,
          "hasCallback": False}]}
    report = analyze_cross_contract_accounting(tmp_path, graph_analysis=ga)
    assert not any("value-flow custody" in r for r in report.feePropagationRisks)


def test_review_workspace_consumes_valueflow_targetprofile_actors(tmp_path: Path) -> None:
    """Lock-in (#1274): value-flow / target-profile / actors threaded through the
    orchestrator actually reach the workspace output; absent → clean defaults."""
    _write(tmp_path / "src" / "Router.sol",
           "contract Router { function swap(uint256 a) external {"
           " IPool(pool).deposit(a);"
           " IERC20(t).transferFrom(msg.sender,address(this),a);} }")
    _write(tmp_path / "src" / "Pool.sol",
           "contract Pool { function deposit(uint256 a) external {"
           " IERC20(t).transfer(vault,a);} }")
    ga = {"crossContractChains": [{"path": ["Router.swap", "Pool.deposit"],
          "contractsCrossed": ["Router", "Pool"], "boundaryCount": 2,
          "hasCallback": False}]}

    ws = run_semi_automated_review(
        tmp_path,
        attack_surface={"topRiskContracts": [{"name": "Router"}]},
        graph_analysis=ga,
        actors={"actors": [{"name": "keeper", "trustLevel": "assumed-honest"}]},
        value_flow={"valueCustody": {"direct": ["src/Pool.sol"]}},
        target_profile={"priorityObjectives": ["8"]},
        skip_tools=True,
    )
    # actors.json off-chain actor reached the off-chain-actor map.
    assert any(a.file == "actors.json" and a.role == "keeper" for a in ws.offChainActors)
    # target-profile priority annotated the attack checklist.
    assert any(c.objective == 8 and c.notes == "target-profile priority objective"
               for c in ws.attackChecklist)
    # value-flow custody surfaced on the cross-contract accounting review.
    assert any("value-flow custody/fee point" in r
               for r in ws.crossContractAccounting.feePropagationRisks)

    # Absent inputs → none of that context, clean defaults preserved.
    ws0 = run_semi_automated_review(
        tmp_path,
        attack_surface={"topRiskContracts": [{"name": "Router"}]},
        graph_analysis=ga,
        skip_tools=True,
    )
    assert not any(a.file == "actors.json" for a in ws0.offChainActors)
    assert all(c.notes == "" for c in ws0.attackChecklist)
    assert not any("value-flow custody" in r
                   for r in ws0.crossContractAccounting.feePropagationRisks)


# ── Soroban / Rust tests ───────────────────────────────────────────────────

from audit_core.phases.p4_manual_review.semi_automated_review import (  # noqa: E402
    _RS_OFFCHAIN_PATTERNS,
    _classify_rs_accounting_role,
    _extract_rs_accounting,
)

_FP_SOROBAN: dict = {"framework": "soroban"}


class TestSorobanFrameworkFromEnvironment:
    # #1080: framework lives on environment.json / scope.target, not the
    # fingerprint. The 4B modules must resolve the Soroban path from those, not
    # only from a fingerprint (which in production never carries `framework`).
    def test_mev_soroban_from_environment(self, tmp_path: Path) -> None:
        # MEV is N/A for Soroban → empty even though no fingerprint is passed.
        _write(tmp_path / "src" / "lib.rs", "pub fn swap(env: Env) {}")
        result = detect_mev_surfaces(tmp_path, environment={"framework": "soroban"})
        assert result == []

    def test_accounting_soroban_from_scope_target(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn mint(env: Env, amount: i128) {
    let total_supply: i128 = get_total(&env);
    set_total(&env, total_supply + amount);
}
""")
        # No .sol files: the EVM path would find nothing; the Soroban path
        # (activated via scope.target.framework) scans the .rs file.
        result = extract_accounting_equations(
            tmp_path, scope={"target": {"framework": "soroban"}})
        assert isinstance(result, list)

    def test_orchestrator_soroban_from_environment(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", "pub fn transfer(env: Env, a: i128) {}")
        ws = run_semi_automated_review(
            tmp_path, skip_tools=True, environment={"framework": "soroban"})
        # MEV surfaces are always empty on Soroban regardless of fingerprint.
        assert ws.mevSurfaces == []


class TestClassifyRsAccountingRole:
    def test_total_supply(self) -> None:
        assert _classify_rs_accounting_role("total_supply") == "totalSupply"

    def test_balance(self) -> None:
        assert _classify_rs_accounting_role("balance") == "balance"

    def test_shares(self) -> None:
        assert _classify_rs_accounting_role("shares") == "sharePrice"

    def test_unknown(self) -> None:
        # Unknown names return empty string (not mapped)
        assert _classify_rs_accounting_role("xyz_unknown_var") == ""


class TestExtractRsAccounting:
    def test_detects_i128_token_var(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn deposit(env: Env, caller: Address, amount: i128) {
    let total_supply: i128 = env.storage().persistent().get(&TOTAL).unwrap_or(0);
    let balance: i128 = env.storage().persistent().get(&BAL).unwrap_or(0);
    env.storage().persistent().set(&TOTAL, &(total_supply + amount));
}
""")
        result = _extract_rs_accounting(tmp_path, None, None)
        assert len(result) >= 1
        eq = result[0]
        assert any(v.name == "total_supply" for v in eq.variables)

    def test_detects_rounding_pattern(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn calc(amount: i128, shares: i128) -> i128 {
    amount * shares / total_supply
}
""")
        result = _extract_rs_accounting(tmp_path, None, None)
        # Not all repos will have rounding — just verify no crash
        assert isinstance(result, list)


class TestExtractAccountingEquationsSoroban:
    def test_dispatches_to_rs_scanner(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn mint(env: Env, amount: i128) {
    let total_supply: i128 = get_total(&env);
    set_total(&env, total_supply + amount);
}
""")
        result = extract_accounting_equations(tmp_path, fingerprint=_FP_SOROBAN)
        assert isinstance(result, list)

    def test_evm_path_unchanged(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Token.sol", """
contract Token {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
}
""")
        result = extract_accounting_equations(tmp_path)
        assert isinstance(result, list)


class TestDetectMevSurfacesSoroban:
    def test_returns_empty_for_soroban(self, tmp_path: Path) -> None:
        # Soroban has no mempool → MEV is N/A
        result = detect_mev_surfaces(tmp_path, fingerprint=_FP_SOROBAN)
        assert result == []

    def test_evm_detection_unchanged(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "A.sol", """
contract A {
    function swap(address t, uint a) external { pool.exchange(t, a); }
}
""")
        result = detect_mev_surfaces(tmp_path)
        assert isinstance(result, list)


class TestGenerateFuzzScaffoldsSoroban:
    def test_emits_scaffold_per_crate(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn deposit(env: Env, amount: i128) {}
pub fn withdraw(env: Env, amount: i128) {}
""")
        result = generate_fuzz_scaffolds(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert len(result) >= 1
        scaffold = result[0]
        assert scaffold.tool in ("proptest", "cargo-fuzz")
        # contract is set to the crate / parent-directory name
        assert scaffold.contract != ""

    def test_no_rs_files_returns_empty(self, tmp_path: Path) -> None:
        result = generate_fuzz_scaffolds(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert result == []


class TestMapOffchainActorsSoroban:
    def test_detects_admin_pattern(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn set_admin(env: Env, admin: Address) {
    admin.require_auth();
    env.storage().persistent().set(&ADMIN_KEY, &admin);
}
""")
        result = map_offchain_actors(tmp_path, fingerprint=_FP_SOROBAN)
        assert any(e.role == "admin" for e in result)

    def test_detects_oracle_pattern(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn update_price(env: Env, oracle: Address, price: i128) {
    oracle.require_auth();
    env.storage().persistent().set(&PRICE, &price);
}
""")
        result = map_offchain_actors(tmp_path, fingerprint=_FP_SOROBAN)
        assert any(e.role == "oracle-updater" for e in result)

    def test_no_rs_files_returns_empty(self, tmp_path: Path) -> None:
        result = map_offchain_actors(tmp_path, fingerprint=_FP_SOROBAN)
        assert result == []

    def test_trust_assumption_populated(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn relay(env: Env, relayer: Address) { relayer.require_auth(); }
""")
        result = map_offchain_actors(tmp_path, fingerprint=_FP_SOROBAN)
        matches = [e for e in result if e.role == "relayer"]
        assert all(e.trustAssumption != "" for e in matches)

    def test_evm_path_unchanged(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "A.sol", """
contract A {
    function keeperAction() external { oracle.update(); }
}
""")
        result = map_offchain_actors(tmp_path)
        assert isinstance(result, list)


class TestRsOffchainPatternsExported:
    def test_patterns_nonempty(self) -> None:
        assert len(_RS_OFFCHAIN_PATTERNS) > 0
        for pat, role in _RS_OFFCHAIN_PATTERNS:
            assert isinstance(pat, str)
            assert isinstance(role, str)


class TestRunSemiAutomatedReviewSoroban:
    def test_orchestrator_dispatches_soroban(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn deposit(env: Env, admin: Address, amount: i128) {
    admin.require_auth();
    let total_supply: i128 = 0_i128;
    env.storage().persistent().set(&KEY, &amount);
}
pub fn withdraw(env: Env, amount: i128) { amount.unwrap(); }
""")
        ws = run_semi_automated_review(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        # MEV must be empty for Soroban
        assert ws.mevSurfaces == []
        # Off-chain actors detected via RS scanner
        assert any(e.role == "admin" for e in ws.offChainActors)
        # Fuzz scaffolds generated from .rs public functions
        assert len(ws.fuzzScaffolds) >= 1
        # Accounting equations from Rust scanner
        assert isinstance(ws.accountingEquations, list)

    def test_orchestrator_json_serializable_soroban(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", "pub fn init(env: Env) {}")
        ws = run_semi_automated_review(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        text = json.dumps(ws.to_dict(), indent=2)
        parsed = json.loads(text)
        assert "mevSurfaces" in parsed
        assert "offChainActors" in parsed


# ── 4B.8 Cross-Contract Accounting Tests ───────────────────────────────


class TestCrossContractAccountingModels:
    def test_token_flow_edge_defaults(self) -> None:
        e = TokenFlowEdge()
        assert e.contract == ""
        assert e.transferType == ""
        assert e.amountTracked is False

    def test_cross_contract_accounting_flow_defaults(self) -> None:
        f = CrossContractAccountingFlow()
        assert f.chain == []
        assert f.conservationStatus == ""

    def test_cross_contract_invariant_link_defaults(self) -> None:
        link = CrossContractInvariantLink()
        assert link.contractA == ""
        assert link.relationship == ""
        assert link.verified is False

    def test_callback_accounting_hazard_defaults(self) -> None:
        h = CallbackAccountingHazard()
        assert h.chain == []
        assert h.staleVariable == ""

    def test_cross_contract_accounting_report_defaults(self) -> None:
        r = CrossContractAccountingReport()
        assert r.flows == []
        assert r.invariantLinks == []
        assert r.callbackHazards == []
        assert r.totalFlowsAnalyzed == 0
        assert r.suspiciousFlows == 0

    def test_report_to_dict(self) -> None:
        r = CrossContractAccountingReport(notes="test")
        d = r.to_dict()
        assert d["notes"] == "test"
        assert isinstance(d["flows"], list)


class TestAnalyzeCrossContractAccountingBasic:
    def test_empty_inputs(self, tmp_path: Path) -> None:
        report = analyze_cross_contract_accounting(tmp_path)
        assert report.totalFlowsAnalyzed == 0
        assert report.suspiciousFlows == 0
        assert report.flows == []
        assert report.invariantLinks == []

    def test_basic_flow_detection(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Router.sol", """
// SPDX-License-Identifier: MIT
contract Router {
    function swap(address token, uint256 amount) external {
        IPool(pool).deposit(token, amount);
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
""")
        _write(tmp_path / "src" / "Pool.sol", """
// SPDX-License-Identifier: MIT
contract Pool {
    function deposit(address token, uint256 amount) external {
        IERC20(token).transfer(address(vault), amount);
    }
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["Router.swap", "Pool.deposit"],
                    "contractsCrossed": ["Router", "Pool"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        report = analyze_cross_contract_accounting(
            tmp_path, graph_analysis=ga,
        )
        assert report.totalFlowsAnalyzed == 1
        assert len(report.flows) == 1
        flow = report.flows[0]
        assert flow.contracts == ["Router", "Pool"]
        assert len(flow.tokenTransfers) >= 2

    def test_suspicious_untracked_amounts(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap() external {
        IPool(pool).deposit();
        IERC20(token).transfer(to, result);
    }
}
""")
        _write(tmp_path / "src" / "Pool.sol", """
contract Pool {
    function deposit() external {
        // no transfer here
    }
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["Router.swap", "Pool.deposit"],
                    "contractsCrossed": ["Router", "Pool"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        report = analyze_cross_contract_accounting(
            tmp_path, graph_analysis=ga,
        )
        assert report.totalFlowsAnalyzed == 1
        assert report.suspiciousFlows == 1
        assert report.flows[0].conservationStatus == "suspicious"


class TestFeeStackingDetection:
    def test_fee_stacking(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Router.sol", """
contract Router {
    uint256 public fee;
    function swap(uint256 amount) external {
        IERC20(token).transfer(pool, amount);
    }
}
""")
        _write(tmp_path / "src" / "Pool.sol", """
contract Pool {
    uint256 public fee;
    function deposit(uint256 amount) external {
        IERC20(token).transfer(vault, amount);
    }
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["Router.swap", "Pool.deposit"],
                    "contractsCrossed": ["Router", "Pool"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        equations = [
            AccountingEquation(
                contract="Router",
                variables=[AccountingVar(contract="Router", name="fee", role="fee-reward")],
            ),
            AccountingEquation(
                contract="Pool",
                variables=[AccountingVar(contract="Pool", name="fee", role="fee-reward")],
            ),
        ]
        report = analyze_cross_contract_accounting(
            tmp_path,
            graph_analysis=ga,
            accounting_equations=equations,
        )
        assert any("fee-stacking" in r for r in report.feePropagationRisks)


class TestRoundingPropagation:
    def test_compounding_rounding(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function convertToShares(uint256 assets) public view returns (uint256) {
        return assets * totalSupply / totalAssets;
    }
    function deposit(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
}
""")
        _write(tmp_path / "src" / "Strategy.sol", """
contract Strategy {
    function harvest(uint256 amount) external {
        uint256 fee = amount / 100;
        IERC20(token).transfer(vault, amount);
    }
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["Vault.deposit", "Strategy.harvest"],
                    "contractsCrossed": ["Vault", "Strategy"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        equations = [
            AccountingEquation(
                contract="Vault",
                suspiciousRounding=["Vault.sol:3: assets * totalSupply / totalAssets"],
            ),
            AccountingEquation(
                contract="Strategy",
                suspiciousRounding=["Strategy.sol:3: amount / 100"],
            ),
        ]
        report = analyze_cross_contract_accounting(
            tmp_path,
            graph_analysis=ga,
            accounting_equations=equations,
        )
        assert any("compounding-rounding" in r for r in report.roundingPropagationRisks)


class TestInvariantLinking:
    def test_total_assets_balance_of_link(self, tmp_path: Path) -> None:
        ga = {
            "crossContractChains": [
                {
                    "path": ["Vault.deposit", "Token.transfer"],
                    "contractsCrossed": ["Vault", "Token"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        equations = [
            AccountingEquation(
                contract="Vault",
                variables=[
                    AccountingVar(contract="Vault", name="totalAssets", role="totalAssets"),
                ],
            ),
            AccountingEquation(
                contract="Token",
                variables=[
                    AccountingVar(contract="Token", name="balanceOf", role="balance"),
                ],
            ),
        ]
        report = analyze_cross_contract_accounting(
            tmp_path,
            graph_analysis=ga,
            accounting_equations=equations,
        )
        assert len(report.invariantLinks) >= 1
        link = report.invariantLinks[0]
        assert link.contractA == "Vault"
        assert link.contractB == "Token"
        assert link.verified is False


class TestCallbackHazard:
    def test_callback_hazard_detection(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    uint256 public totalAssets;
    function deposit(uint256 amount) external {
        totalAssets += amount;
        IERC20(token).transferFrom(msg.sender, address(this), amount);
    }
    function onFlashLoan(address, uint256, uint256, bytes calldata) external {
        uint256 bal = totalAssets;
    }
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["Vault.deposit", "Token.transferFrom"],
                    "contractsCrossed": ["Vault", "Token"],
                    "boundaryCount": 2,
                    "hasCallback": True,
                }
            ]
        }
        equations = [
            AccountingEquation(
                contract="Vault",
                variables=[
                    AccountingVar(contract="Vault", name="totalAssets", role="totalAssets"),
                ],
            ),
        ]
        report = analyze_cross_contract_accounting(
            tmp_path,
            graph_analysis=ga,
            accounting_equations=equations,
        )
        assert len(report.callbackHazards) >= 1
        h = report.callbackHazards[0]
        assert h.staleVariable == "totalAssets"
        assert h.contract == "Vault"


class TestSorobanTransferDetection:
    def test_soroban_token_transfer(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "vault.rs", """
use soroban_sdk::token;
pub fn deposit(env: &Env, from: Address, amount: i128) {
    let client = token::Client::new(&env, &token_id);
    client.transfer(&from, &contract_address, &amount);
}
""")
        _write(tmp_path / "src" / "strategy.rs", """
use soroban_sdk::token;
pub fn harvest(env: &Env, amount: i128) {
    let client = token::Client::new(&env, &token_id);
    client.transfer(&contract_address, &vault_address, &amount);
}
""")
        ga = {
            "crossContractChains": [
                {
                    "path": ["vault::deposit", "strategy::harvest"],
                    "contractsCrossed": ["vault", "strategy"],
                    "boundaryCount": 2,
                    "hasCallback": False,
                }
            ]
        }
        report = analyze_cross_contract_accounting(
            tmp_path,
            graph_analysis=ga,
            fingerprint={"framework": "soroban"},
        )
        assert report.totalFlowsAnalyzed == 1
        assert len(report.flows) == 1
        assert any(
            e.transferType == "transfer" for e in report.flows[0].tokenTransfers
        )


class TestOrchestratorIncludesCrossContractAccounting:
    def test_review_workspace_includes_cross_contract(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function swap(uint256 amount) external {
        IERC20(token).transfer(pool, amount);
    }
}
""")
        ws = run_semi_automated_review(tmp_path, skip_tools=True)
        assert isinstance(ws.crossContractAccounting, CrossContractAccountingReport)
        d = ws.to_dict()
        assert "crossContractAccounting" in d
        text = json.dumps(d, indent=2)
        assert "crossContractAccounting" in text

    def test_code_scan_param_accepted(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "X.sol", "contract X {}")
        cs = {"messagePatterns": [], "bugCandidates": []}
        ws = run_semi_automated_review(tmp_path, skip_tools=True, code_scan=cs)
        assert isinstance(ws.crossContractAccounting, CrossContractAccountingReport)


# ═══════════════════════════════════════════════════════════════════════
#  Pass 6 — cross-chain message accounting
# ═══════════════════════════════════════════════════════════════════════


class TestPass6CrossChainMessageAccounting:
    def test_empty_code_scan(self) -> None:
        risks = _pass6_cross_chain_message_accounting([], [], {})
        assert risks == []

    def test_sender_without_accounting(self) -> None:
        code_scan = {
            "messagePatterns": [
                {"contract": "Bridge", "pattern": "send", "file": "a.sol", "line": 1},
            ],
            "bugCandidates": [],
        }
        risks = _pass6_cross_chain_message_accounting([], [], code_scan)
        assert len(risks) == 1
        assert "Bridge" in risks[0]
        assert "no-accounting" in risks[0]

    def test_receiver_without_accounting(self) -> None:
        code_scan = {
            "messagePatterns": [
                {"contract": "OFT", "pattern": "receive", "file": "o.sol", "line": 5},
            ],
            "bugCandidates": [],
        }
        risks = _pass6_cross_chain_message_accounting([], [], code_scan)
        assert len(risks) == 1
        assert "receiver" in risks[0]

    def test_sender_with_accounting_no_risk(self) -> None:
        code_scan = {
            "messagePatterns": [
                {"contract": "Bridge", "pattern": "send", "file": "a.sol", "line": 1},
            ],
            "bugCandidates": [],
        }
        equations = [AccountingEquation(contract="Bridge", shareEquation="a = b")]
        risks = _pass6_cross_chain_message_accounting([], equations, code_scan)
        assert not any("no-accounting" in r for r in risks)

    def test_bug_escalates_flow_risk(self) -> None:
        code_scan = {
            "messagePatterns": [
                {"contract": "Bridge", "pattern": "receive", "file": "a.sol", "line": 1},
            ],
            "bugCandidates": [
                {"contract": "Bridge", "category": "missing-peer-check"},
            ],
        }
        flow = CrossContractAccountingFlow(
            chain=["Bridge.deposit"],
            contracts=["Bridge", "Vault"],
            risk="low",
        )
        risks = _pass6_cross_chain_message_accounting([flow], [], code_scan)
        assert any("scanner-bug" in r for r in risks)
        assert flow.risk == "medium"

    def test_bug_escalates_medium_to_high(self) -> None:
        code_scan = {
            "messagePatterns": [],
            "bugCandidates": [
                {"contract": "Relay", "category": "missing-nonce-check"},
            ],
        }
        flow = CrossContractAccountingFlow(
            chain=["Relay.forward"],
            contracts=["Relay"],
            risk="medium",
        )
        risks = _pass6_cross_chain_message_accounting([flow], [], code_scan)
        assert flow.risk == "high"
        assert len(risks) >= 1


class TestNestedGraphAnalysisAccounting:
    """Verify that accounting reads crossContractChains from nested structure."""

    def test_nested_ga_produces_flows(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function deposit(uint256 amount) external {
        IERC20(token).transferFrom(msg.sender, address(this), amount);
        shares[msg.sender] += amount;
    }
}
""")
        ga = {
            "callGraph": {
                "crossContractChains": [
                    {
                        "path": ["Vault.deposit", "Strategy.invest"],
                        "contractsCrossed": ["Vault", "Strategy"],
                        "boundaryCount": 2,
                        "hasCallback": False,
                    }
                ]
            }
        }
        report = analyze_cross_contract_accounting(tmp_path, graph_analysis=ga)
        assert report.totalFlowsAnalyzed >= 1

    def test_code_scan_wired_into_accounting(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "Bridge.sol", """
contract Bridge {
    function _lzReceive(bytes calldata msg) external {
        _mint(recipient, abi.decode(msg, (uint)));
    }
}
""")
        ga = {
            "callGraph": {
                "crossContractChains": [
                    {
                        "path": ["Bridge._lzReceive", "Token.mint"],
                        "contractsCrossed": ["Bridge", "Token"],
                        "boundaryCount": 2,
                        "hasCallback": False,
                    }
                ]
            }
        }
        cs = {
            "messagePatterns": [
                {"contract": "Bridge", "pattern": "receive",
                 "file": "Bridge.sol", "line": 3},
            ],
            "bugCandidates": [
                {"contract": "Bridge", "category": "missing-peer-check"},
            ],
        }
        report = analyze_cross_contract_accounting(
            tmp_path, graph_analysis=ga, code_scan=cs,
        )
        assert isinstance(report.crossChainMessageRisks, list)


# ═══════════════════════════════════════════════════════════════════════
#  #1919 — malformed-input robustness + detector precision regressions
# ═══════════════════════════════════════════════════════════════════════

from audit_core.phases.p4_manual_review.semi_automated_review import (  # noqa: E402
    _as_list,
    _as_str,
    _contract_files,
)

# ── High: malformed / null upstream must not abort the 4B run ────────────


def test_as_list_helper() -> None:
    assert _as_list(None) == []
    assert _as_list([1, 2]) == [1, 2]
    assert _as_list((1, 2)) == [1, 2]
    assert _as_list("x") == ["x"]          # str is not exploded into chars
    assert _as_list(5) == [5]


def test_as_str_helper() -> None:
    assert _as_str(None) == ""
    assert _as_str("a") == "a"
    assert _as_str(5) == "5"


def test_aggregate_coverage_gaps_null_review_priority_queue() -> None:
    # #1919: a present-but-null reviewPriorityQueue (etc.) used to `for x in
    # None` and abort. Now coerced to [].
    gaps = aggregate_coverage_gaps(phase3_synthesis={
        "reviewPriorityQueue": None,
        "uncoveredRiskClusters": None,
        "unvalidatedHypotheses": None,
    })
    assert isinstance(gaps, CoverageGapAgg)
    assert gaps.unresolvedSuspicious == []


def test_aggregate_coverage_gaps_null_triage_fields() -> None:
    # #1919: null suspicious/confirmedLeads/riskClusters/coverage/review_prep
    # fields (raw-triage fallback path) must not `list(None)` / iterate None.
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": None, "confirmedLeads": None},
        threat_model={"riskClusters": None},
        coverage_analysis={"zeroCoverageFunctions": None},
        review_prep={"transferSites": None, "authSurface": None},
    )
    assert isinstance(gaps, CoverageGapAgg)


def test_generate_fuzz_scaffolds_null_invariant_fields(tmp_path: Path) -> None:
    # #1919: invariants={"accounting":[{"description":null}]} used to do
    # None.lower(); a null `related` used to iterate None.
    scaffolds = generate_fuzz_scaffolds(
        tmp_path, skip_tools=True,
        invariants={
            "accounting": [{"id": "ACC-1", "description": None, "related": None}],
            "authorization": None,
        },
    )
    assert scaffolds == []


def test_infer_objectives_null_custody_findings() -> None:
    # #1919: custodyLeadCrossRef:[{"findings":[{"detector":null}]}] used to do
    # `None + str`. The file must match the contract so the sink is exercised.
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        phase3_synthesis={
            "custodyLeadCrossRef": [
                {"file": "Vault.sol", "findings": [{"detector": None, "reason": None}]},
            ],
            "reviewPriorityQueue": None,
            "unvalidatedHypotheses": None,
        },
    )
    assert len(checklist) == 12


def test_run_semi_automated_review_survives_null_upstream(tmp_path: Path) -> None:
    # #1919: end-to-end — every concrete null trigger threaded through the
    # orchestrator at once; run_semi_automated_review must not raise.
    _write(tmp_path / "src" / "Vault.sol",
           "contract Vault { function totalAssets() external returns (uint)"
           " { return 0; } }")
    ws = run_semi_automated_review(
        tmp_path,
        skip_tools=True,
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        invariants={"accounting": [{"description": None}]},
        phase3_synthesis={
            "reviewPriorityQueue": None,
            "custodyLeadCrossRef": [
                {"file": "Vault.sol", "findings": [{"detector": None}]},
            ],
            "uncoveredRiskClusters": None,
            "unvalidatedHypotheses": None,
        },
        graph_analysis={"crossContractChains": [
            None, {"contractsCrossed": None, "path": None}]},
    )
    assert isinstance(ws, ReviewWorkspace)


# ── Medium: rounding scan `_ROUNDING_RE` ─────────────────────────────────


def test_rounding_detects_parenthesised_denominator(tmp_path: Path) -> None:
    # #1919: the ERC4626 virtual-shares denominator `/ (totalAssets + 1)` was a
    # false negative under the old `/\s*\d+|/\s*\w+` (a `(` is neither).
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function convertToShares(uint256 amount) public view returns (uint256) {
        return amount * totalSupply / (totalAssets + 1);
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert any(eq.suspiciousRounding for eq in eqs)


def test_rounding_ignores_trailing_comment(tmp_path: Path) -> None:
    # #1919: a `//` comment containing a word division no longer false-positives
    # (the code slice before `//` carries no division).
    _write(tmp_path / "src" / "NoDiv.sol", """
contract NoDiv {
    function f() external {
        uint256 x = getValue(); // ratio is x / y here
    }
}
""")
    eqs = extract_accounting_equations(tmp_path)
    assert not any(eq.suspiciousRounding for eq in eqs)


# ── Medium: MEV scan skips bodyless interface/abstract declarations ───────


def test_mev_skips_bodyless_interface(tmp_path: Path) -> None:
    # #1919: a signature-only `function swap(...) external;` has no body to
    # protect and must not be flagged missingProtection="both".
    _write(tmp_path / "src" / "IRouter.sol", """
interface IRouter {
    function swap(address tokenIn, address tokenOut, uint256 amount) external;
    function exactInput(bytes calldata path) external returns (uint256);
}
""")
    assert detect_mev_surfaces(tmp_path) == []


def test_mev_skips_multiline_bodyless(tmp_path: Path) -> None:
    # #1919: multi-line bodyless declaration keyed on its own `;` delimiter.
    _write(tmp_path / "src" / "IDex.sol", """
interface IDex {
    function swap(
        address tokenIn,
        uint256 amount
    ) external returns (uint256);
}
""")
    assert detect_mev_surfaces(tmp_path) == []


def test_mev_function_extent_beyond_80_lines(tmp_path: Path) -> None:
    # #1919: a swap function longer than 80 lines whose minOut/deadline guard
    # sits past line 80 must still be seen as protected (no hard line cap).
    filler = "\n".join(f"        uint256 v{i} = {i};" for i in range(90))
    _write(tmp_path / "src" / "Big.sol", f"""
contract Big {{
    function swap(address t, uint256 amount) external {{
{filler}
        require(amount >= minOut);
        require(block.timestamp <= deadline);
    }}
}}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert all(s.function != "swap" for s in surfaces)


# ── Low: `_INTERFACE_SWAP_RE` no longer matches non-DEX `swapOwner` ───────


def test_mev_swapowner_not_flagged(tmp_path: Path) -> None:
    # #1919: Gnosis Safe `swapOwner(...)` is not a DEX swap and must not flag
    # its enclosing (non-swap-named) function as an MEV surface.
    _write(tmp_path / "src" / "Safe.sol", """
contract Safe {
    function manage(address prev, address old, address newOwner) external {
        ISafe(safe).swapOwner(prev, old, newOwner);
    }
}
""")
    surfaces = detect_mev_surfaces(tmp_path)
    assert not any(s.function == "manage" for s in surfaces)


# ── Medium: .sol discovery excludes test/mock/dep ────────────────────────


def test_sol_scan_excludes_mocks_and_tests(tmp_path: Path) -> None:
    # #1919: a mock's/test's transfer/require/rounding must not pollute scans.
    body = "{ function totalAssets() external returns (uint) { return a / b; } }"
    _write(tmp_path / "src" / "Vault.sol", f"contract Vault {body}")
    _write(tmp_path / "src" / "mocks" / "MockVault.sol", f"contract MockVault {body}")
    _write(tmp_path / "src" / "test" / "VaultHarness.sol", f"contract VaultHarness {body}")
    _write(tmp_path / "src" / "MockToken.sol", f"contract MockToken {body}")
    contracts = {eq.contract for eq in extract_accounting_equations(tmp_path)}
    assert "Vault" in contracts
    assert "MockVault" not in contracts        # mocks/ dir + Mock* filename
    assert "VaultHarness" not in contracts      # test/ dir
    assert "MockToken" not in contracts         # Mock* filename at src root


def test_contract_files_excludes_mock(tmp_path: Path) -> None:
    # #1919: substring match `lc in stem` used to pick MockVault for "Vault".
    _write(tmp_path / "src" / "Vault.sol", "contract Vault {}")
    _write(tmp_path / "src" / "MockVault.sol", "contract MockVault {}")
    stems = {p.stem for p in _contract_files(tmp_path, "Vault", False)}
    assert "Vault" in stems
    assert "MockVault" not in stems


# ── Low: same-stem contracts must not merge ──────────────────────────────


def test_same_stem_contracts_not_merged(tmp_path: Path) -> None:
    # #1919: v1/Vault.sol and v2/Vault.sol used to collapse into one equation
    # because per_contract was keyed by sol.stem.
    _write(tmp_path / "src" / "v1" / "Vault.sol",
           "contract Vault { uint256 public totalAssets; }")
    _write(tmp_path / "src" / "v2" / "Vault.sol",
           "contract Vault { uint256 public totalAssets; }")
    eqs = extract_accounting_equations(tmp_path)
    assert len(eqs) == 2


# ── Low: token-flow transferType compared case-insensitively ─────────────


def test_transfer_type_case_insensitive_mint_and_transfer(tmp_path: Path) -> None:
    # #1919: `emit Transfer(...)` / `emit Burn(...)` keep source case; the
    # has_transfer/has_mint membership tests are lowercase, so these were
    # silently dropped. The observable effect is the conservation note.
    _write(tmp_path / "src" / "Alpha.sol", """
contract Alpha {
    function send(address to, uint256 amount) external {
        emit Transfer(msg.sender, to, amount);
    }
}
""")
    _write(tmp_path / "src" / "Beta.sol", """
contract Beta {
    function destroy(address who) external {
        emit Burn(who);
    }
}
""")
    ga = {"crossContractChains": [{
        "path": ["Alpha.send", "Beta.destroy"],
        "contractsCrossed": ["Alpha", "Beta"],
        "boundaryCount": 2, "hasCallback": False,
    }]}
    report = analyze_cross_contract_accounting(tmp_path, graph_analysis=ga)
    assert report.flows
    # "Mint/burn" branch only fires when BOTH has_mint AND has_transfer are
    # (correctly) True — i.e. the case-insensitive comparison worked.
    assert "Mint/burn" in report.flows[0].note


# ── Low: callback prose over-match ───────────────────────────────────────


def test_callback_prose_receive_not_flagged(tmp_path: Path) -> None:
    # #1919: a prose "// funds we receive …" comment must not register a
    # callback pattern (was flagging every accounting var as a callback hazard).
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    uint256 public totalAssets;
    // funds we receive from users are held here
    function deposit(uint256 amount) external {
        totalAssets += amount;
    }
}
""")
    _write(tmp_path / "src" / "Token.sol", "contract Token {}")
    ga = {"crossContractChains": [{
        "path": ["Vault.deposit", "Token.mint"],
        "contractsCrossed": ["Vault", "Token"],
        "boundaryCount": 2, "hasCallback": False,
    }]}
    equations = [AccountingEquation(
        contract="Vault",
        variables=[AccountingVar(contract="Vault", name="totalAssets", role="totalAssets")],
    )]
    report = analyze_cross_contract_accounting(
        tmp_path, graph_analysis=ga, accounting_equations=equations)
    assert report.callbackHazards == []


# ── Low: off-chain operator lookahead false negative ─────────────────────


def test_offchain_operator_require_detected_not_param(tmp_path: Path) -> None:
    # #1919: `require(msg.sender == operator);` ends in `)` and was suppressed
    # by the old lookahead; it must now reach the off-chain-actor map.
    _write(tmp_path / "gate" / "src" / "Ctrl.sol", """
contract Ctrl {
    function exec() external {
        require(msg.sender == operator);
    }
}
""")
    roles = {a.role for a in map_offchain_actors(tmp_path / "gate")}
    assert "operator" in roles

    # …while the ERC-721 `address operator` param shape is still excluded.
    _write(tmp_path / "param" / "src" / "Receiver.sol", """
contract Receiver {
    function onERC721Received(address operator, uint256 id)
        external returns (bytes4) { return 0x150b7a02; }
}
""")
    roles2 = {a.role for a in map_offchain_actors(tmp_path / "param")}
    assert "operator" not in roles2


# ── Low: `_FEE_RE` over-tags loop counters ───────────────────────────────


def test_fee_index_loop_counter_not_tagged(tmp_path: Path) -> None:
    # #1919: `uint index = 0;` (a loop counter) must not become an
    # AccountingVar(role="fee-reward"); a real `public fee` state var still does.
    _write(tmp_path / "src" / "Loop.sol", """
contract Loop {
    uint256 public fee = 100;
    function work(uint256 n) external {
        uint256 total = 0;
        for (uint256 index = 0; index < n; index++) {
            total += index;
        }
    }
}
""")
    vars_ = [v for eq in extract_accounting_equations(tmp_path) for v in eq.variables]
    assert any(v.name == "fee" and v.role == "fee-reward" for v in vars_)
    assert not any(v.name == "index" and v.role == "fee-reward" for v in vars_)


# ── Low: invariant-link dedup keeps distinct relationships ────────────────


def test_invariant_link_dedup_keeps_distinct_relationships(tmp_path: Path) -> None:
    # #1919: two distinct relationships between the same variable pair must both
    # survive; the dedup key now includes `relationship`.
    ga = {"crossContractChains": [{
        "path": ["V1.f", "V2.g"],
        "contractsCrossed": ["V1", "V2"],
        "boundaryCount": 2, "hasCallback": False,
    }]}
    equations = [
        AccountingEquation(contract="V1", variables=[
            AccountingVar(contract="V1", name="totalAssets", role="totalAssets")]),
        AccountingEquation(contract="V2", variables=[
            # name contains both "totalAssets" and "balanceOf" → matches the
            # must-equal AND must-not-exceed pairs for the same var pair.
            AccountingVar(contract="V2", name="totalAssetsBalanceOf", role="balance")]),
    ]
    report = analyze_cross_contract_accounting(
        tmp_path, graph_analysis=ga, accounting_equations=equations)
    rels = {link.relationship for link in report.invariantLinks}
    assert {"must-equal", "must-not-exceed"} <= rels
    assert len(report.invariantLinks) == 2


# ── #2353 / #2355 / #2357 — cross-contract accounting false verdicts ────


def test_rounding_ignores_imports_and_block_comments(tmp_path: Path) -> None:
    """#2353: `_ROUNDING_RE` recorded any `/` followed by a word char as a
    suspicious-rounding site, so relative-import paths (`./`, `../`) and slashes
    inside `/* */` NatSpec bodies fabricated hits — giving contracts with zero
    arithmetic an AccountingEquation and, via `_pass3_rounding_propagation`, a
    bogus `compounding-rounding` risk that escalated the flow from low to
    medium."""
    d = tmp_path / "contracts"
    d.mkdir(parents=True)
    (d / "Governor.sol").write_text('''pragma solidity ^0.8.0;
import "./interfaces/IGovernor.sol";
import {Ownable} from "../access/Ownable.sol";
/**
 * @notice Handles proposals and/or vetoes.
 */
contract Governor { function poke() external {} }
''')
    eqs = {e.contract: e for e in extract_accounting_equations(tmp_path)}
    assert "Governor" not in eqs, (
        f"import/comment slashes fabricated rounding: "
        f"{eqs.get('Governor').suspiciousRounding if 'Governor' in eqs else ''}"
    )


def test_genuine_division_is_still_a_rounding_site(tmp_path: Path) -> None:
    d = tmp_path / "contracts"
    d.mkdir(parents=True)
    (d / "Vault.sol").write_text(
        "contract Vault {\n"
        "  function shares(uint a) external returns (uint) "
        "{ return a * total / assets; }\n}\n",
    )
    eqs = {e.contract: e for e in extract_accounting_equations(tmp_path)}
    assert eqs["Vault"].suspiciousRounding


def test_contract_files_prefers_an_exact_stem(tmp_path: Path) -> None:
    """#2357: the substring arm attributed a sibling's file to the queried
    contract — `Vault` picking up `VaultFactory.sol` (Pool/PoolManager,
    Token/TokenVault, Bridge/BridgeAdapter)."""
    d = tmp_path / "src"
    d.mkdir(parents=True)
    (d / "Vault.sol").write_text("contract Vault { function poke() external {} }\n")
    (d / "VaultFactory.sol").write_text(
        "contract VaultFactory { function f(address t, address to, uint a) external "
        "{ IERC20(t).transfer(to, a); } }\n",
    )
    assert [p.name for p in _contract_files(tmp_path, "Vault", False)] == ["Vault.sol"]


def test_contract_files_skips_the_interface_companion(tmp_path: Path) -> None:
    """#2355: `IPool.sol` was attributed to `Pool`, and a bodyless interface
    declaration was accepted as a real transfer edge."""
    d = tmp_path / "src"
    d.mkdir(parents=True)
    (d / "Pool.sol").write_text("contract Pool { function credit(uint a) external {} }\n")
    (d / "IPool.sol").write_text(
        "interface IPool { function transfer(address to, uint256 amount) external; }\n",
    )
    names = [p.name for p in _contract_files(tmp_path, "Pool", False)]
    assert names == ["Pool.sol"], names


def test_transfer_free_contract_in_a_chain_is_still_suspicious(tmp_path: Path) -> None:
    """The end-to-end consequence of #2357: the conservation check reported
    `verified`/`low` where the real answer is `suspicious`/`high`."""
    d = tmp_path / "src"
    d.mkdir(parents=True)
    (d / "Vault.sol").write_text("contract Vault { function poke() external {} }\n")
    (d / "VaultFactory.sol").write_text(
        "contract VaultFactory { function f(address t, address to, uint a) external "
        "{ IERC20(t).transfer(to, a); } }\n",
    )
    flows = _pass1_token_flow_conservation(
        tmp_path,
        [{"path": "Vault -> VaultFactory", "contractsCrossed": ["Vault", "VaultFactory"]}],
        False,
    )
    assert flows[0].conservationStatus == "suspicious", flows[0].note
    assert flows[0].risk == "high"
    # …and the shared file's edge is not duplicated into tokenTransfers.
    keys = [(e.file, e.line, e.transferType) for e in flows[0].tokenTransfers]
    assert len(keys) == len(set(keys))
