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
        # The assertion used to be `isinstance(result, list)`, which the EVM
        # path's empty list satisfies just as well — so the scope.target →
        # Soroban dispatch could be deleted outright and this test stayed
        # green. Name the variable the .rs scan is the only path that finds.
        # (#2471)
        result = extract_accounting_equations(
            tmp_path, scope={"target": {"framework": "soroban"}})
        names = {v.name for eq in result for v in eq.variables}
        assert "total_supply" in names, result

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
        # The fixture never had a rounding site at all — `_RS_ROUNDING_RE`
        # needs the division to close on `;`/`)`, and the assertion was
        # `isinstance(result, list)`, so a test named "detects rounding
        # pattern" asserted nothing about rounding and passed on an empty
        # list. Give it a real division site and pin both the flagged line and
        # the share equation the same scan derives. (#2471)
        _write(tmp_path / "src" / "lib.rs", """
pub fn calc(amount: i128, shares: i128) -> i128 {
    let price: i128 = amount * shares / total_supply;
    price
}
""")
        result = _extract_rs_accounting(tmp_path, None, None)
        assert len(result) == 1, result
        eq = result[0]
        assert any("total_supply" in hit for hit in eq.suspiciousRounding), eq
        assert eq.shareEquation == "shares / total_supply", eq


class TestExtractAccountingEquationsSoroban:
    def test_dispatches_to_rs_scanner(self, tmp_path: Path) -> None:
        _write(tmp_path / "src" / "lib.rs", """
pub fn mint(env: Env, amount: i128) {
    let total_supply: i128 = get_total(&env);
    set_total(&env, total_supply + amount);
}
""")
        # `isinstance(result, list)` is what the dataclass default already is:
        # stubbing the whole `if is_soroban:` branch out with `return []` left
        # this test green, so the fingerprint → Soroban dispatch was unguarded.
        # Assert a variable only the .rs scanner can produce. (#2471)
        result = extract_accounting_equations(tmp_path, fingerprint=_FP_SOROBAN)
        names = {v.name for eq in result for v in eq.variables}
        assert "total_supply" in names, result
        roles = {v.role for eq in result for v in eq.variables}
        assert "totalSupply" in roles, result

    def test_evm_path_unchanged(self, tmp_path: Path) -> None:
        # Same vacuous assertion on the other arm: the EVM path has to keep
        # deriving its variables from the .sol declarations, so name them.
        # (#2471)
        _write(tmp_path / "src" / "Token.sol", """
contract Token {
    uint256 public totalSupply;
    mapping(address => uint256) public balanceOf;
}
""")
        result = extract_accounting_equations(tmp_path)
        assert [eq.contract for eq in result] == ["Token"], result
        by_name = {v.name: v for eq in result for v in eq.variables}
        assert by_name["totalSupply"].varType == "uint256"
        assert by_name["balanceOf"].role == "balance"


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
        # `isinstance(result, list)` also holds for the Soroban early return,
        # so this test could not tell the two arms apart — name the swap the
        # EVM scan is the only path that reaches. (#2471)
        result = detect_mev_surfaces(tmp_path)
        assert [m.function for m in result] == ["swap"], result
        assert result[0].isValueChanging is True


class TestGenerateFuzzScaffoldsSoroban:
    def test_emits_scaffold_per_crate(self, tmp_path: Path) -> None:
        # Rewritten for #2385/#2387: the old fixture was a single `src/lib.rs`
        # at the repo root asserting only `scaffold.contract != ""`, which
        # passed while every crate of a real workspace collapsed into one
        # bucket named "src". Use the canonical `contracts/<crate>/src/lib.rs`
        # layout with two crates, and pin the names.
        for crate in ("token", "vault"):
            _write(tmp_path / "contracts" / crate / "Cargo.toml",
                   f'[package]\nname = "{crate}"\n')
            _write(tmp_path / "contracts" / crate / "src" / "lib.rs", """
pub fn deposit(env: Env, amount: i128) {}
pub fn withdraw(env: Env, amount: i128) {}
""")
        result = generate_fuzz_scaffolds(tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
        assert {s.contract for s in result} == {"token", "vault"}
        assert all(s.tool in ("proptest", "cargo-fuzz") for s in result)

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
        # Same vacuous shape assertion: pin the role the EVM pattern set
        # derives, so the .sol arm cannot be stubbed out silently. (#2471)
        result = map_offchain_actors(tmp_path)
        assert any(e.role == "oracle-updater" for e in result), result
        assert all(e.trustAssumption for e in result), result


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
        # `isinstance(..., list)` is the dataclass default, so replacing the
        # whole `_pass6_cross_chain_message_accounting(...)` call with `[]`
        # left this test green — the code_scan → pass-6 wiring was unprotected.
        # Assert both halves of pass 6 actually reach the report: the
        # message endpoint with no accounting equation, and the scanner
        # bugCandidate that escalates the flow it sits on. (#2471)
        risks = report.crossChainMessageRisks
        assert any(
            r.startswith("cross-chain-receiver-no-accounting: Bridge")
            for r in risks
        ), risks
        assert any(
            "missing-peer-check" in r and r.startswith("flow-with-scanner-bug:")
            for r in risks
        ), risks
        assert [f.risk for f in report.flows] == ["high"], report.flows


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
    # Scoped to the V1→V2 orientation: since #2396 each pair is enumerated in
    # both orientations, so V2→V1 legitimately contributes a third link
    # (totalAssetsBalanceOf must-equal totalAssets) that the old count excluded.
    forward = [lk for lk in report.invariantLinks
               if (lk.contractA, lk.contractB) == ("V1", "V2")]
    assert {"must-equal", "must-not-exceed"} <= {lk.relationship for lk in forward}
    assert len(forward) == 2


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


# ── #2393 / #2394 / #2396 / #2399 / #2434 / #2436 / #2438 / #2439 ────────
# 4B reads code, not prose — and the cross-contract passes must not depend on
# traversal order or emit one record per duplicate occurrence.

from audit_core.phases.p4_manual_review.semi_automated_review import (  # noqa: E402
    _pass4_invariant_linking,
    _pass5_callback_hazards,
)


def test_mev_ignores_commented_out_function(tmp_path: Path) -> None:
    # #2393: the signature regex ran on the raw line, so a commented-out
    # `// function withdrawAll(...)` was reported as an unprotected MEV surface
    # at a line that holds no code — an invented finding an auditor has to chase
    # to a function that does not exist.
    _write(tmp_path / "src" / "Pool.sol", """
contract Pool {
    // function withdrawAll(address to) external onlyOwner { pay(to); }
    function ping() external view returns (uint256) { return 1; }
}
""")
    assert detect_mev_surfaces(tmp_path) == []


def test_mev_ignores_function_named_in_natspec(tmp_path: Path) -> None:
    # #2393: NatSpec prose naming a function ("Calls function
    # swapExactTokensForTokens() on the pool") fabricated an MEV surface, and
    # `_function_is_bodyless` could not filter it because its per-line comment
    # stripping ran on into the next real function's `{`.
    _write(tmp_path / "src" / "Pool.sol", """
contract Pool {
    /**
     * @dev Calls function swapExactTokensForTokens() on the pool and
     *      settles the difference.
     */
    function settle() external { ledger.credit(msg.sender); }
}
""")
    assert [s.function for s in detect_mev_surfaces(tmp_path)] == []


def test_mev_skips_view_and_pure_getters(tmp_path: Path) -> None:
    # #2394: state mutability was never checked, so the eight ERC-4626-mandated
    # `max*`/`preview*` view getters were all reported as missing slippage and
    # deadline protection — meaningless for a function that moves no value, and
    # eight false alarms on every vault the pipeline sees.
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function maxDeposit(address) public view returns (uint256) { return cap; }
    function previewDeposit(uint256 a) public view returns (uint256) { return a; }
    function maxMint(address) public view returns (uint256) { return cap; }
    function previewMint(uint256 a) public view returns (uint256) { return a; }
    function maxWithdraw(address) public view returns (uint256) { return cap; }
    function previewWithdraw(uint256 a) public view returns (uint256) { return a; }
    function maxRedeem(address) public view returns (uint256) { return cap; }
    function previewRedeem(uint256 a) public pure returns (uint256) { return a; }
}
""")
    assert detect_mev_surfaces(tmp_path) == []


def test_mev_state_changing_swap_still_flagged_alongside_view_getters(
    tmp_path: Path,
) -> None:
    # #2394: the mutability gate must not silence the real finding — a
    # state-changing, unprotected swap next to the view getters is still a
    # sandwich surface.
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function previewRedeem(uint256 a) public view returns (uint256) { return a; }
    function redeem(uint256 shares) external { pool.exchange(shares); }
}
""")
    by_func = {s.function: s for s in detect_mev_surfaces(tmp_path)}
    assert set(by_func) == {"redeem"}
    assert by_func["redeem"].missingProtection == "both"


def test_mev_brace_in_string_literal_does_not_truncate_extent(tmp_path: Path) -> None:
    # #2438: `_function_extent` counted braces with no string awareness, so a
    # `}` inside a revert/emit string closed the function early — the body's own
    # minOut/deadline guards were never seen and a fully protected withdraw was
    # reported `missingProtection="both"`.
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    function withdraw(uint256 amt) external {
        emit Note("closing brace: }");
        uint256 minOut = quote(amt);
        uint256 deadline = expiry;
        uint256 out = pool.exchange(amt);
        require(out >= minOut, "slippage");
        require(block.timestamp <= deadline, "expired");
    }
}
""")
    assert detect_mev_surfaces(tmp_path) == []


def test_accounting_ignores_natspec_prose(tmp_path: Path) -> None:
    # #2434: 4B.1 matched the accounting regexes against raw lines, so NatSpec
    # naming totalAssets/totalSupply created AccountingVar entries for a
    # contract that declares neither — fabricated variables that then feed
    # `_pass4_invariant_linking` and `_pass5_callback_hazards`.
    _write(tmp_path / "src" / "Doc.sol", """
/**
 * @notice totalAssets() is not implemented here; see Vault.sol.
 * @dev totalSupply is tracked by the token contract.
 */
contract Doc {
    uint256 public x;
}
""")
    eqs = {e.contract: e for e in extract_accounting_equations(tmp_path)}
    assert "Doc" not in eqs, [
        (v.name, v.role) for v in eqs["Doc"].variables
    ] if "Doc" in eqs else ""


def test_accounting_captures_every_term_on_a_line(tmp_path: Path) -> None:
    # #2434: only the first accounting term per line was captured, so
    # `amount * totalSupply / totalAssets` recorded totalSupply and dropped
    # totalAssets — the denominator of the share-price equation went missing
    # from the variable index the cross-contract passes are built on.
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    function convertToShares(uint256 amount) public view returns (uint256) {
        uint256 shares = amount * totalSupply / totalAssets;
        return shares;
    }
}
""")
    eqs = {e.contract: e for e in extract_accounting_equations(tmp_path)}
    names = {v.name for v in eqs["Vault"].variables}
    assert {"totalSupply", "totalAssets"} <= names, names


def test_rs_rounding_ignores_trailing_and_inline_comments(tmp_path: Path) -> None:
    # #2436: the Rust path only skipped a *full-line* `//` comment, so a
    # trailing `// uses a / b;` or an inline `/* ratio a / b; */` fabricated a
    # suspiciousRounding entry — and an AccountingEquation for a crate that has
    # none, which then feeds `_pass3_rounding_propagation`. The `.rs`
    # counterpart of test_rounding_ignores_trailing_comment.
    _write(tmp_path / "src" / "lib.rs", """
pub fn poke(env: Env) {
    let flag = true; // uses a / b;
    let n = 1; /* ratio a / b; */
    let p = env.foo(); // see docs/api;
}
""")
    result = _extract_rs_accounting(tmp_path, None, None)
    assert all(not eq.suspiciousRounding for eq in result), [
        eq.suspiciousRounding for eq in result
    ]


def test_rs_genuine_division_is_still_a_rounding_site(tmp_path: Path) -> None:
    # #2436: comment blanking must not silence real Rust arithmetic.
    _write(tmp_path / "src" / "lib.rs", """
pub fn calc(amount: i128, total: i128) -> i128 {
    amount / total;
}
""")
    result = _extract_rs_accounting(tmp_path, None, None)
    assert any(eq.suspiciousRounding for eq in result)


def test_invariant_linking_is_chain_order_independent() -> None:
    # #2396: pairs were enumerated in one orientation only, so whether the
    # asymmetric `totalSupply derived-from totalAssets` link is surfaced
    # depended on the order graph-analysis listed the contracts in — the core
    # share-price invariant vanished whenever the vault came first.
    equations = [
        AccountingEquation(contract="Vault", variables=[
            AccountingVar(contract="Vault", name="totalAssets", role="totalAssets")]),
        AccountingEquation(contract="Strategy", variables=[
            AccountingVar(contract="Strategy", name="totalSupply", role="totalSupply")]),
    ]
    expected = ("Strategy", "Vault", "totalSupply", "totalAssets", "derived-from")

    def _links(order: list[str]) -> set[tuple[str, str, str, str, str]]:
        links = _pass4_invariant_linking(
            equations, [{"path": ["a"], "contractsCrossed": order}])
        return {
            (lk.contractA, lk.contractB, lk.variableA, lk.variableB, lk.relationship)
            for lk in links
        }

    assert expected in _links(["Vault", "Strategy"])
    assert _links(["Vault", "Strategy"]) == _links(["Strategy", "Vault"])


def test_callback_hazards_deduped_per_distinct_variable(tmp_path: Path) -> None:
    # #2399: accounting vars were indexed per *matching source line*, so a
    # variable mentioned on N lines emitted N byte-identical hazards (206 for 6
    # distinct ones in the reported repro) — artifact bloat that buries the real
    # leads in review-workspace.json.
    body = "\n".join(
        f"        uint256 v{i} = totalSupply + totalAssets + balanceOf;"
        for i in range(40)
    )
    _write(tmp_path / "src" / "Alpha.sol", f"""
contract Alpha {{
    function onFlashLoan(address, uint256, uint256, bytes calldata) external {{
{body}
    }}
}}
""")
    equations = [AccountingEquation(contract="Alpha", variables=[
        AccountingVar(contract="Alpha", name=n, role="")
        # 40 occurrences apiece, exactly as 4B.1 records them.
        for n in ("totalSupply", "totalAssets", "balanceOf") for _ in range(40)
    ])]
    chains = [{
        "path": ["Alpha.onFlashLoan", "Beta.pull"],
        "contractsCrossed": ["Alpha", "Beta"],
        "hasCallback": True,
    }]
    hazards = _pass5_callback_hazards(tmp_path, chains, equations, False)
    keys = [(tuple(h.chain), h.contract, h.staleVariable) for h in hazards]
    assert len(keys) == len(set(keys)), len(keys)
    assert {h.staleVariable for h in hazards} == {
        "totalSupply", "totalAssets", "balanceOf"}


def test_coverage_gaps_null_title_falls_back_to_detector() -> None:
    # #2439: `item.get("title", item.get("detector"))` only covers an ABSENT
    # key — an explicit `"title": null` yielded None, failed the isinstance
    # guard and dropped the lead from unresolvedSuspicious entirely, silently
    # losing the highest-confidence unresolved lead after the sort.
    gaps = aggregate_coverage_gaps(triage={"suspicious": [
        {"title": None, "detector": "reentrancy-scan", "confidence": 0.9},
        {"title": None, "detector": None, "confidence": 0.1},
    ]})
    assert gaps.unresolvedSuspicious[0] == "reentrancy-scan"
    assert len(gaps.unresolvedSuspicious) == 2


# ═══════════════════════════════════════════════════════════════════════
#  #2376 / #2379 / #2381 / #2383 / #2385 / #2387 / #2389 / #2390 —
#  4B source resolution, fee tagging, Soroban crate identity, null sinks
# ═══════════════════════════════════════════════════════════════════════

from audit_core.phases.p4_manual_review.semi_automated_review import (  # noqa: E402
    _rs_crate_name,
    _sol_files,
)


def test_monorepo_layout_is_scanned_by_all_of_4b(tmp_path: Path) -> None:
    # #2376: 4B.1/4B.3/4B.7 globbed four hardcoded root dirs (src, contracts,
    # solidity, protocol), so a monorepo laid out as `packages/*/contracts`
    # yielded no accounting equations, no MEV surfaces and no off-chain actors
    # — indistinguishable from a clean target — while 4B.8's `_contract_files`
    # walked the whole repo and still emitted conservation verdicts over the
    # very same contract.
    _write(tmp_path / "packages" / "core" / "contracts" / "Vault.sol", """
contract Vault {
    address public keeper;
    uint256 public totalAssets;
    function swap(uint256 a) external {
        uint256 x = a / 2;
        token.transfer(msg.sender, x);
    }
}
""")
    assert [p.name for p in _sol_files(tmp_path)] == ["Vault.sol"]
    assert {eq.contract for eq in extract_accounting_equations(tmp_path)} == {"Vault"}
    assert [s.function for s in detect_mev_surfaces(tmp_path)] == ["swap"]
    assert {a.role for a in map_offchain_actors(tmp_path)} == {"keeper"}
    # …and 4B.8 now resolves contracts against that same file set.
    assert _contract_files(tmp_path, "Vault", False) == _sol_files(tmp_path)


def test_sol_gather_honours_scope_in_scope(tmp_path: Path) -> None:
    # #2376: the gather ignored scope.json entirely. An explicit `inScope`
    # narrows it, and an untrusted entry — a non-string, an absolute path, or a
    # `..` traversal escaping the repo — is skipped rather than read.
    _write(tmp_path / "apps" / "v2" / "Vault.sol",
           "contract Vault {\n    uint256 public protocolFee;\n}\n")
    _write(tmp_path / "apps" / "v1" / "Old.sol",
           "contract Old {\n    uint256 public protocolFee;\n}\n")
    scope = {"inScope": ["apps/v2", "../outside/Evil.sol", "/etc/passwd", 7]}
    assert [p.name for p in _sol_files(tmp_path, scope)] == ["Vault.sol"]
    eqs = extract_accounting_equations(tmp_path, scope=scope)
    assert {eq.contract for eq in eqs} == {"Vault"}
    # 4B.8 resolves contracts from the same narrowed set, not the whole repo.
    assert _contract_files(tmp_path, "Old", False, scope) == []
    assert _contract_files(tmp_path, "Old", False) != []


def test_sol_gather_skips_vendored_dependency_trees(tmp_path: Path) -> None:
    # The repo-wide walk that fixes #2376 must not pull in a Foundry `lib/`
    # submodule: a vendored OpenZeppelin source is not the audit target, and
    # scanning it would bury the real contracts under third-party noise.
    _write(tmp_path / "src" / "Vault.sol", "contract Vault { uint256 public fee; }")
    _write(tmp_path / "lib" / "oz" / "contracts" / "ERC20.sol",
           "contract ERC20 { uint256 public fee; }")
    assert [p.name for p in _sol_files(tmp_path)] == ["Vault.sol"]


def test_camelcase_and_uninitialised_fee_vars_are_tagged(tmp_path: Path) -> None:
    # #2381: fee tagging required the bare word `fee`/`reward` to BE the declared
    # identifier *and* an `=` on the same line, so the ordinary conventions
    # (`protocolFee`, `performanceFee`, `feeBps`) and an uninitialised
    # `uint256 public fee;` were never tagged `role="fee-reward"` — leaving
    # `_pass2_fee_propagation`'s fee-stacking / fee-truncation detection dead.
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    uint256 public protocolFee = 100;
    uint256 public performanceFee;
    uint256 public feeBps;
    uint256 public reward;
}
""")
    fees = {v.name for eq in extract_accounting_equations(tmp_path)
            for v in eq.variables if v.role == "fee-reward"}
    assert fees == {"protocolFee", "performanceFee", "feeBps", "reward"}


def test_fee_named_config_knob_is_not_an_amount(tmp_path: Path) -> None:
    # #2381: widening the fee keyword to a substring of the identifier must not
    # start tagging config knobs — an `address public feeRecipient` carries no
    # value, so feeding it to the fee-stacking correlation would be a fabricated
    # signal. `totalDebt` keeps its own accounting role instead of being
    # double-recorded as a fee, and a loop counter is still untagged (#1919).
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    address public feeRecipient;
    bool public feesPaused;
    uint256 public totalDebt;
    function work(uint256 n) external {
        for (uint256 index = 0; index < n; index++) { n += index; }
    }
}
""")
    vars_ = [v for eq in extract_accounting_equations(tmp_path) for v in eq.variables]
    assert [v.name for v in vars_ if v.role == "fee-reward"] == []
    assert [(v.name, v.role) for v in vars_ if v.name == "totalDebt"] == [
        ("totalDebt", "debt")]


def test_fee_stacking_fires_on_camelcase_fee_vars(tmp_path: Path) -> None:
    # #2381 end-to-end: with nothing tagged `fee-reward`, `_pass2_fee_propagation`
    # returned no risk for a chain whose contracts each independently take a
    # fee — exactly the compounding-fee hazard 4B.8 exists to surface.
    _write(tmp_path / "src" / "Router.sol", """
contract Router {
    uint256 public swapFee;
    function swap(uint256 a) external { IERC20(t).transfer(pool, a); }
}
""")
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    uint256 public protocolFee;
    function deposit(uint256 a) external { IERC20(t).transfer(msg.sender, a); }
}
""")
    ga = {"crossContractChains": [{
        "path": ["Router.swap", "Vault.deposit"],
        "contractsCrossed": ["Router", "Vault"],
        "boundaryCount": 2, "hasCallback": False,
    }]}
    report = analyze_cross_contract_accounting(
        tmp_path, graph_analysis=ga,
        accounting_equations=extract_accounting_equations(tmp_path))
    assert any("fee-stacking" in r for r in report.feePropagationRisks)


def test_soroban_workspace_crates_are_not_collapsed(tmp_path: Path) -> None:
    # #2385/#2387: the crate name was the file's parent directory — always `src`
    # for the canonical `contracts/<crate>/src/lib.rs` layout — so every crate in
    # a workspace merged into one AccountingEquation named "src" that matches no
    # name in `contractsCrossed` (passes 2-5 of 4B.8 inert on Soroban targets),
    # and exactly one fuzz scaffold covered the whole workspace.
    for crate in ("token", "vault", "oracle"):
        _write(tmp_path / "contracts" / crate / "Cargo.toml",
               f'[package]\nname = "{crate}"\n')
        _write(tmp_path / "contracts" / crate / "src" / "lib.rs", """
pub fn deposit(env: Env, amount: i128) {
    let total_supply: i128 = get(&env);
    let share = amount / total_supply;
}
""")
    assert {eq.contract for eq in _extract_rs_accounting(tmp_path)} == {
        "token", "vault", "oracle"}
    scaffolds = generate_fuzz_scaffolds(
        tmp_path, skip_tools=True, fingerprint=_FP_SOROBAN)
    assert {s.contract for s in scaffolds} == {"token", "vault", "oracle"}


def test_rs_crate_name_never_resolves_to_src(tmp_path: Path) -> None:
    # #2385/#2387: with no Cargo.toml to key off, the crate must still not be
    # named after the `src`/`bin`/`tests` sub-directory holding the file.
    rs = tmp_path / "crates" / "pool" / "src" / "lib.rs"
    assert _rs_crate_name(rs, tmp_path) == "pool"
    _write(tmp_path / "crates" / "pool" / "Cargo.toml", '[package]\nname = "pool"\n')
    assert _rs_crate_name(rs, tmp_path) == "pool"


def test_prepare_diff_targets_null_vendored_deps(tmp_path: Path) -> None:
    # #2389: `.get("vendoredDeps", [])` returns a stored None unchanged, so a
    # provenance.json carrying `"vendoredDeps": null` raised TypeError — and
    # because 4B.2 runs second in the orchestrator the whole 4B run aborted
    # before any review-workspace artifact was written.
    assert prepare_diff_targets(tmp_path, provenance={"vendoredDeps": None}) == []
    _write(tmp_path / "src" / "Vault.sol", "contract Vault { uint256 public fee; }")
    out = tmp_path / "audit-output"
    ws = run_semi_automated_review(
        tmp_path, provenance={"vendoredDeps": None}, skip_tools=True, output_dir=out)
    assert isinstance(ws, ReviewWorkspace)
    assert (out / "raw" / "review-workspace.txt").exists()


def test_string_literal_slash_is_not_a_rounding_site(tmp_path: Path) -> None:
    # #2379: a `/` inside a quoted literal — an error string, or the path in the
    # `from "…"` continuation of a multi-line import, which the import-line
    # guard never sees — was recorded as a suspicious-rounding site, giving an
    # arithmetic-free contract an AccountingEquation that
    # `_pass3_rounding_propagation` escalated to a compounding-rounding risk.
    _write(tmp_path / "src" / "Token.sol", '''pragma solidity ^0.8.0;
import "./interfaces/IThing.sol";
import {
    IERC20
} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract Token {
    function poke() external { require(ok, "token/not-ready"); }
}
''')
    assert extract_accounting_equations(tmp_path) == []


def test_natspec_formula_is_not_the_share_equation(tmp_path: Path) -> None:
    # #2383: `_ACCOUNTING_RE`/`_SHARE_EQUATION_RE` ran on raw lines and
    # `shareEquation` keeps the first match in file order, so a NatSpec warning
    # *against* a formula was recorded as the contract's share equation — a doc
    # comment presented to the auditor as the implementation.
    _write(tmp_path / "src" / "Registry.sol", '''
/// @notice never compute shares as assets * totalSupply / totalAssets
contract Registry {
    function poke() external {}
}
''')
    assert extract_accounting_equations(tmp_path) == []


def test_mev_ignores_a_commented_out_swap(tmp_path: Path) -> None:
    # #2390: `_FUNC_SIG_RE`/`_MEV_FUNC_RE` ran on raw lines, so a value-moving
    # function commented out inside a `/* … */` block was reported as an
    # unprotected MEV surface while the real, fully protected `swap` was
    # correctly skipped — the whole MEV output for the file against code that is
    # not in the compiled contract.
    _write(tmp_path / "src" / "Router.sol", '''
contract Router {
/*
    function oldSwap(uint256 amt) external { pool.exchange(amt); }
*/
    function swap(uint256 amt, uint256 minOut, uint256 deadline) external {
        pool.exchange(amt);
    }
}
''')
    assert detect_mev_surfaces(tmp_path) == []


# ── #2442 / #2444 / #2446 / #2448 / #2450 / #2451 / #2453 ────────────────
# The workspace must say when it could not run, must fill the fields its own
# artifact contract declares, and must not fabricate a control-plane actor out
# of ERC-721 boilerplate.

from audit_core.phases.p4_manual_review.semi_automated_review import (  # noqa: E402
    _pass2_fee_propagation,
    _pass3_rounding_propagation,
    _scan_file_for_transfers,
)


def test_offchain_operator_not_fabricated_from_erc721_boilerplate(
    tmp_path: Path,
) -> None:
    # The `operator` pattern's fixed-width `(?<!address )` lookbehind only ever
    # suppressed the bare `address operator` parameter, so on a stock ERC-721 the
    # `ApprovalForAll` event's `address indexed operator`, the
    # `_operatorApprovals` mapping and its indexing expressions, and the
    # `@param operator` NatSpec each fabricated an off-chain-actor row carrying
    # the "privileged control-plane actor" trust assumption — a user-delegated
    # NFT approval is not an off-chain operator, and every NFT in scope got the
    # false alarm. (#2446, #2448)
    _write(tmp_path / "nft" / "src" / "NFT.sol", """
contract NFT {
    event ApprovalForAll(address indexed owner, address indexed operator, bool ok);
    mapping(address => mapping(address => bool)) private _operatorApprovals;
    /// @param operator the address which called safeTransferFrom
    function setApprovalForAll(address operator, bool approved) external {
        _operatorApprovals[msg.sender][operator] = approved;
    }
    function isApprovedForAll(address owner, address operator)
        external view returns (bool) {
        return _operatorApprovals[owner][operator];
    }
    // the caller must be the owner or an approved operator
}
""")
    entries = map_offchain_actors(tmp_path / "nft")
    assert [e for e in entries if e.role == "operator"] == [], entries


def test_offchain_operator_control_sites_still_detected(tmp_path: Path) -> None:
    # The counterpart to #2446/#2448: narrowing the pattern to control sites must
    # not lose a genuine off-chain operator. A declared `address public operator`,
    # an `onlyOperator` gate, an `msg.sender == operator` check and an
    # `operator = …` setter are each a real privileged control-plane actor.
    _write(tmp_path / "ctrl" / "src" / "Ctrl.sol", """
contract Ctrl {
    address public operator;
    modifier onlyOperator() { _; }
    function setOperator(address _op) external {
        operator = _op;
    }
    function exec() external {
        require(msg.sender == operator);
    }
}
""")
    entries = map_offchain_actors(tmp_path / "ctrl")
    ops = [e for e in entries if e.role == "operator"]
    assert ops, entries
    assert all(e.trustAssumption for e in ops)


def test_contract_files_substring_fallback_is_bounded(tmp_path: Path) -> None:
    # With no exact `Vault.sol`, the unbounded `lc in stem` fallback credited
    # every sibling merely *containing* the name — `VaultRouterHelper`,
    # `C1` picking up `C10`/`C100` — so those files' transfer edges landed in the
    # chain's `tokenTransfers` and could flip its `conservationStatus`. Only a
    # conventional implementation suffix still counts as the same contract.
    # (#2450)
    d = tmp_path / "src"
    for name in ("VaultRouterHelper", "VaultFactory", "VaultV2", "VaultImpl"):
        _write(d / f"{name}.sol", f"contract {name} {{}}\n")
    stems = {p.stem for p in _contract_files(tmp_path, "Vault", False)}
    assert stems == {"VaultV2", "VaultImpl"}, stems


def test_contract_files_substring_fallback_does_not_inflate_transfers(
    tmp_path: Path,
) -> None:
    # The end-to-end consequence of #2450: a sibling's transfer edges were
    # credited to the queried contract, inflating `tokenTransfers` for the chain.
    d = tmp_path / "src"
    _write(d / "VaultRouterHelper.sol",
           "contract VaultRouterHelper { function f(address t, address to, uint a) "
           "external { IERC20(t).transfer(to, a); } }\n")
    _write(d / "Router.sol",
           "contract Router { function g(address t, address to, uint a) external "
           "{ IERC20(t).transfer(to, a); } }\n")
    flows = _pass1_token_flow_conservation(
        tmp_path,
        [{"path": "Vault -> Router", "contractsCrossed": ["Vault", "Router"]}],
        False,
    )
    files = {e.file for e in flows[0].tokenTransfers}
    assert files == {"src/Router.sol"}, files


def test_rounding_sites_merge_across_same_stem_contracts() -> None:
    # `AccountingEquation.contract` is the file stem, and two in-scope files that
    # share one (`v1/Vault.sol` + `v2/Vault.sol`, deliberately kept as separate
    # equations) both carry `contract="Vault"`. Both propagation passes indexed
    # by that stem with *assignment*, so only the last file's sites survived and
    # `roundingSites` undercounted the chain's rounding surface. (#2451)
    eqs = [
        AccountingEquation(contract="Vault", suspiciousRounding=["v1/Vault.sol:10: a/b"]),
        AccountingEquation(contract="Vault", suspiciousRounding=["v2/Vault.sol:20: c/d"]),
        AccountingEquation(contract="Router", suspiciousRounding=["src/Router.sol:5: e/f"]),
    ]
    flows = [CrossContractAccountingFlow(
        chain=["Vault → Router"], contracts=["Vault", "Router"],
    )]
    _pass3_rounding_propagation(flows, eqs)
    assert flows[0].roundingSites == ["Vault: 2 sites", "Router: 1 sites"]


def test_fee_truncation_counts_every_same_stem_rounding_site() -> None:
    # The same assignment-not-merge bug in `_pass2_fee_propagation`, which also
    # rebuilt the index from scratch on every flow. (#2451)
    eqs = [
        AccountingEquation(
            contract="Vault",
            variables=[AccountingVar(contract="Vault", name="fee", role="fee-reward")],
            suspiciousRounding=["v1/Vault.sol:10: a/b"],
        ),
        AccountingEquation(contract="Vault", suspiciousRounding=["v2/Vault.sol:20: c/d"]),
        AccountingEquation(
            contract="Router",
            variables=[AccountingVar(contract="Router", name="fee", role="fee-reward")],
        ),
    ]
    flows = [CrossContractAccountingFlow(
        chain=["Vault → Router"], contracts=["Vault", "Router"],
    )]
    risks = _pass2_fee_propagation(flows, eqs)
    assert any("fee-truncation: Vault takes fee and has rounding (2 sites)" in r
               for r in risks), risks


def test_conservation_note_is_deterministic(tmp_path: Path) -> None:
    # `flow.note` interpolated raw sets, whose repr order varies with
    # PYTHONHASHSEED — so two runs over an unchanged repo produced a
    # byte-different review-workspace.json with identical content, and an auditor
    # diffing a re-run against the baseline saw phantom churn. (#2453)
    d = tmp_path / "src"
    for name in ("Alpha", "Bravo", "Charlie", "Delta"):
        _write(d / f"{name}.sol",
               f"contract {name} {{ function f(address t, address to, uint a) "
               "external { IERC20(t).transfer(to, a); } }\n")
    _write(d / "Echo.sol", "contract Echo { function poke() external {} }\n")
    chain = [{"path": "c", "contractsCrossed":
              ["Alpha", "Bravo", "Charlie", "Delta", "Echo"]}]
    note = _pass1_token_flow_conservation(tmp_path, chain, False)[0].note
    assert note == (
        "Transfer at Alpha, Bravo, Charlie, Delta "
        "but not all contracts (Echo)"
    ), note


# ── #2458 / #2481 ────────────────────────────────────────────────────────
# The cross-contract accounting passes must report a contract's fee surface
# once, and their client-facing notes must read as contract names.


def test_conservation_note_carries_no_python_literal_syntax(
    tmp_path: Path,
) -> None:
    # The 'suspicious' conservation note interpolated its two containers whole,
    # so review-workspace.json and the rendered markdown carried Python literal
    # syntax — `Transfer at ['Alpha'] but not all contracts (['Echo'])` — into
    # a note the client reads. (#2481)
    d = tmp_path / "src"
    for name in ("Alpha", "Bravo"):
        _write(d / f"{name}.sol",
               f"contract {name} {{ function f(address t, address to, uint a) "
               "external { IERC20(t).transfer(to, a); } }\n")
    _write(d / "Echo.sol", "contract Echo { function poke() external {} }\n")
    chain = [{"path": "c", "contractsCrossed": ["Alpha", "Bravo", "Echo"]}]
    note = _pass1_token_flow_conservation(tmp_path, chain, False)[0].note
    assert note == "Transfer at Alpha, Bravo but not all contracts (Echo)", note
    for ch in ("[", "]", "{", "}", "'"):
        assert ch not in note, note


def test_fee_points_report_each_fee_variable_once() -> None:
    # `extract_accounting_equations` appends one AccountingVar per matching
    # source line, so a `fee` read on three lines of Vault.sol rendered as
    # `feePoints: ["Vault: fee, fee, fee"]` — the reviewer reading the chain's
    # fee surface saw an occurrence count where the distinct fee variables
    # belong, and a two-fee contract was indistinguishable from a
    # one-fee-mentioned-twice contract. (#2458)
    eqs = [
        AccountingEquation(contract="Vault", variables=[
            AccountingVar(contract="Vault", name="fee", role="fee-reward"),
            AccountingVar(contract="Vault", name="fee", role="fee-reward"),
            AccountingVar(contract="Vault", name="perfFee", role="fee-reward"),
            AccountingVar(contract="Vault", name="fee", role="fee-reward"),
        ]),
        AccountingEquation(contract="Router", variables=[
            AccountingVar(contract="Router", name="fee", role="fee-reward"),
        ]),
    ]
    flows = [CrossContractAccountingFlow(
        chain=["Vault → Router"], contracts=["Vault", "Router"],
    )]
    _pass2_fee_propagation(flows, eqs)
    # First-seen order preserved, each name once.
    assert flows[0].feePoints == ["Vault: fee, perfFee", "Router: fee"], (
        flows[0].feePoints
    )


def test_absent_slither_and_missing_upstream_are_recorded_in_notes(
    tmp_path: Path, monkeypatch,
) -> None:
    # An absent slither plus no upstream artifacts at all wrote an all-empty
    # review-workspace.json with `notes: ""` — indistinguishable from "analysed
    # and clean", the exact confusion `runner.tool_skip_reason` exists to
    # prevent, and neither the CLI nor the MCP wrapper filled it in. (#2442)
    monkeypatch.setattr(
        "audit_core.phases.p4_manual_review.semi_automated_review.tool_skip_reason",
        lambda binary, **kw: f"{binary} not found on PATH",
    )
    _write(tmp_path / "src" / "A.sol", "contract A { uint256 public totalAssets; }\n")
    ws = run_semi_automated_review(tmp_path)
    assert "slither not found on PATH" in ws.notes
    for label in ("review_prep", "threat_model", "attack_surface",
                  "coverage_analysis", "phase3_synthesis", "graph_analysis"):
        assert f"upstream artifact absent: {label}" in ws.notes, ws.notes


def test_cross_contract_report_notes_why_it_did_not_run() -> None:
    # `CrossContractAccountingReport.notes` was declared and never written, so a
    # 4B.8 that ran on nothing was byte-identical to one that analysed a
    # genuinely conservative protocol. (#2442)
    report = analyze_cross_contract_accounting(Path("."), graph_analysis=None)
    assert "did not run" in report.notes
    assert "graph-analysis" in report.notes


def test_token_flow_edge_names_its_enclosing_function(tmp_path: Path) -> None:
    # `TokenFlowEdge.function` was hardcoded to "" at every construction site, so
    # the token-flow map gave a reviewer the file and line of each transfer but
    # never the call site — the field the artifact contract declares. (#2444)
    src = tmp_path / "src" / "Vault.sol"
    _write(src, """
contract Vault {
    function withdraw(address t, address to, uint256 a) external {
        IERC20(t).transfer(to, a);
    }
    function issue(address to, uint256 a) external {
        _mint(to, a);
    }
}
""")
    edges = _scan_file_for_transfers(src, tmp_path, False)
    by_type = {e.transferType.lower(): e.function for e in edges}
    assert by_type.get("transfer") == "withdraw", edges
    assert by_type.get("mint") == "issue", edges


def test_accounting_equations_carry_property_stubs(tmp_path: Path) -> None:
    # `AccountingEquation.propertyStubs` was declared and rendered (render.py
    # prints a "Property stubs" line) but never written, so the section was
    # always blank and Phase 5 got no per-contract starting point from 4B.1.
    # (#2444)
    _write(tmp_path / "src" / "Vault.sol", """
contract Vault {
    uint256 public totalAssets;
    uint256 public totalSupply;
}
""")
    eqs = extract_accounting_equations(tmp_path)
    stubs = [s for eq in eqs for s in eq.propertyStubs]
    assert "echidna_totalAssets_covers_liabilities()" in stubs, stubs
    assert "echidna_totalSupply_matches_minted()" in stubs, stubs


def test_fuzz_scaffold_and_diff_target_carry_a_written_path(tmp_path: Path) -> None:
    # `FuzzScaffold.scaffoldPath` and `DiffTarget.diffuscScaffold` were declared
    # and never written, so a 4B.5 "scaffold" named a contract and a tool but
    # pointed at nothing, and the module docstring's diffusc promise was
    # unbacked — every peer phase that emits scaffolds sets scaffoldPath. (#2444)
    repo = tmp_path / "repo"
    _write(repo / "crate" / "src" / "lib.rs", "pub fn deposit(amount: i128) {}\n")
    out = tmp_path / "out"

    scaffolds = generate_fuzz_scaffolds(repo, output_dir=out, fingerprint=_FP_SOROBAN)
    assert scaffolds and all(s.scaffoldPath for s in scaffolds), scaffolds
    assert all(Path(s.scaffoldPath).is_file() for s in scaffolds), scaffolds

    targets = prepare_diff_targets(
        repo,
        provenance={"vendoredDeps": [{
            "path": "lib/openzeppelin",
            "locallyModified": True,
            "diffSummary": "lib/openzeppelin/ERC20.sol | 5 +++--\n",
        }]},
        output_dir=out,
    )
    assert targets and targets[0].diffuscScaffold, targets
    assert Path(targets[0].diffuscScaffold).is_file()


def test_scaffold_write_degrades_when_output_dir_is_unwritable(
    tmp_path: Path, monkeypatch,
) -> None:
    # Graceful degradation: an unwritable output directory must not abort the
    # review — the scaffold path degrades to "" and everything else still runs.
    # (#2444)
    def _boom(*args: object, **kwargs: object) -> None:
        raise OSError("read-only file system")

    monkeypatch.setattr(Path, "mkdir", _boom)
    targets = prepare_diff_targets(
        tmp_path,
        provenance={"vendoredDeps": [{
            "path": "lib/oz", "locallyModified": True, "diffSummary": "",
        }]},
        output_dir=tmp_path / "out",
    )
    assert targets[0].diffuscScaffold == ""
    assert targets[0].reference == "lib/oz"


# ══════════════════════════════════════════════════════════════════════
#  #2417 — the phase3-synthesis branch is the production path
# ══════════════════════════════════════════════════════════════════════

# mcp_server loads p3_automated_triage/phase3-synthesis.json and threads it
# through review_workspace, so `if syn:` in aggregate_coverage_gaps and in
# _infer_relevant_objectives is what actually runs on a real audit. Every
# existing test that reached those branches passed all-null queue / cluster /
# hypothesis lists, so the loop bodies never iterated: gutting either branch
# left the whole suite green and the reviewer's blind-spot map could have
# silently become empty. These fixtures exercise the bodies. (#2417)
_SYNTHESIS: dict = {
    "reviewPriorityQueue": [
        # no boostReasons → unresolved: a suspicious entry point with no
        # confirmed lead behind it
        {"entryPoint": "Vault.withdraw", "accessControl": "onlyOwner"},
        # boosted by a confirmed lead → resolved, must NOT be listed
        {"entryPoint": "Vault.deposit", "accessControl": "none",
         "boostReasons": ["confirmed reentrancy lead"]},
        # unresolved with no accessControl → bare entry point, no `[...]`
        {"entryPoint": "Router.swap"},
        {"entryPoint": None},          # unlabelable → dropped, never ""
        "not-a-dict",
    ],
    "uncoveredRiskClusters": ["oracle-manipulation", "reentrancy", "", 7],
    "unvalidatedHypotheses": [
        # already an uncovered cluster → must not be repeated as a blind spot
        {"riskCluster": "reentrancy"},
        {"riskCluster": "", "hypothesis": "Vault share price can be inflated"},
        {"riskCluster": None, "hypothesis": None},
        None,
    ],
}


def test_synthesis_unresolved_labels_are_built_from_the_priority_queue() -> None:
    # The `if syn:` branch builds `unresolvedSuspicious` as
    # "<entryPoint> [<accessControl>]" for every queue entry with no
    # boostReasons — that list is what tells the reviewer which suspicious
    # entry points no confirmed lead accounts for. Emptying the loop left the
    # suite green, i.e. an auditor could have been handed a blank map. (#2417)
    gaps = aggregate_coverage_gaps(phase3_synthesis=_SYNTHESIS)
    assert gaps.unresolvedSuspicious == ["Vault.withdraw [onlyOwner]", "Router.swap"]


def test_synthesis_clusters_and_blind_spots_are_populated() -> None:
    # `untestedRiskClusters` comes from synthesis `uncoveredRiskClusters`
    # (already cross-referenced), and `synthesisBlindSpots` from the
    # unvalidated hypotheses that are not already an uncovered cluster — the
    # audit dead zones. Both loop bodies were unexercised. (#2417)
    gaps = aggregate_coverage_gaps(phase3_synthesis=_SYNTHESIS)
    assert gaps.untestedRiskClusters == ["oracle-manipulation", "reentrancy"]
    # "reentrancy" is already an untested cluster — a blind spot is what the
    # cluster list does *not* already say
    assert gaps.synthesisBlindSpots == ["Vault share price can be inflated"]


def test_synthesis_is_preferred_over_raw_triage() -> None:
    # The branch is an either/or: when synthesis is present the raw-triage
    # fallback must not also contribute, or the reviewer sees the same lead
    # twice under two different labels. (#2417)
    gaps = aggregate_coverage_gaps(
        triage={"suspicious": [{"title": "raw lead", "category": "reentrancy"}]},
        threat_model={"riskClusters": [{"name": "access-control"}]},
        phase3_synthesis=_SYNTHESIS,
    )
    assert all("raw lead" not in x for x in gaps.unresolvedSuspicious), gaps
    assert "access-control" not in gaps.untestedRiskClusters, gaps


def test_attack_checklist_objectives_come_from_the_priority_queue() -> None:
    # `_infer_relevant_objectives` reads a queue entry's `accessControl` and
    # `boostReasons` for category keywords; with the loop emptied every
    # objective fell back to `relevant=True` (the "no signal → check
    # everything" default), which is indistinguishable from a working
    # inference and hides that the synthesis signal was never read. (#2417)
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        phase3_synthesis={
            "reviewPriorityQueue": [
                {"entryPoint": "Vault.withdraw",
                 "accessControl": "access-control gap",
                 "boostReasons": ["oracle price staleness"]},
                # a different contract's entry point must not leak in
                {"entryPoint": "Router.swap", "accessControl": "reentrancy"},
            ],
        },
    )
    relevant = {i.objective for i in checklist if i.relevant}
    # access-control → {4, 9}; oracle → {6, 11}; reentrancy ({1, 2, 7}) is
    # Router's, not Vault's
    assert relevant == {4, 6, 9, 11}, sorted(relevant)


def test_attack_checklist_objectives_come_from_unvalidated_hypotheses() -> None:
    # The dead-zone arm of the same branch: an unvalidated hypothesis naming
    # the contract flags the objectives no tool has covered yet. (#2417)
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}]},
        phase3_synthesis={
            "unvalidatedHypotheses": [
                {"riskCluster": "Vault upgrade path",
                 "hypothesis": "initializer can be re-run"},
                {"riskCluster": "Router front-running"},
            ],
        },
    )
    relevant = {i.objective for i in checklist if i.relevant}
    assert relevant == {8}, sorted(relevant)


# ═══════════════════════════════════════════════════════════════════════
#  #3697 — 4B .sol gather: an npm scope directory is a vendored tree
# ═══════════════════════════════════════════════════════════════════════


def test_sol_gather_skips_npm_scope_dirs(tmp_path: Path) -> None:
    # The whole-repo fallback — the path every engagement that declares no
    # `scope.inScope` takes — excluded vendored trees by literal directory NAME
    # (`lib`, `node_modules`) and so could not see an npm SCOPE. An
    # explorer-sourced target unpacks its standard-json under its own import
    # paths, which puts stock OpenZeppelin at `contracts/<unit>/@openzeppelin/`
    # and pulled it into the accounting / MEV / off-chain-actor scans as if it
    # were the audit surface. (#3697)
    _write(tmp_path / "src" / "Vault.sol", "contract Vault { uint256 public fee; }")
    _write(tmp_path / "src" / "@openzeppelin" / "contracts" / "ERC20.sol",
           "contract ERC20 { uint256 public fee; }")
    assert [p.name for p in _sol_files(tmp_path)] == ["Vault.sol"]


def test_npm_scope_gather_matches_a_component_not_a_prefix(tmp_path: Path) -> None:
    # A bare `@` directory, a `@@doubled` one and a *file* named `@Weird.sol`
    # are not package scopes and stay in the gather. (#3697)
    _write(tmp_path / "src" / "@" / "Odd.sol", "contract Odd {}")
    _write(tmp_path / "src" / "@@doubled" / "Two.sol", "contract Two {}")
    _write(tmp_path / "src" / "@Weird.sol", "contract Weird {}")
    _write(tmp_path / "src" / "@chainlink" / "Feed.sol", "contract Feed {}")
    assert {p.name for p in _sol_files(tmp_path)} == {
        "Odd.sol", "Two.sol", "@Weird.sol",
    }
