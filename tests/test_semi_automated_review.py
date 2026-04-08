"""Tests for Phase 4B — Semi-Automated Review."""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    AccountingEquation,
    AccountingVar,
    AttackChecklistItem,
    CoverageGapAgg,
    DiffTarget,
    FuzzScaffold,
    MevSurface,
    OffChainActorEntry,
    ReviewWorkspace,
)
from audit_core.phases.p4_manual_review.semi_automated_review import (
    _OBJECTIVES,
    _classify_accounting_role,
    aggregate_coverage_gaps,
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


# ── 4B.2 differential review prep ───────────────────────────────────────


def test_prepare_diff_targets_with_vendored() -> None:
    prov = {
        "vendoredDeps": [
            {"reference": "openzeppelin/contracts@4.9.0", "modifiedFiles": ["ERC20.sol"]},
            {"reference": "uniswap/v3-core@1.0.0", "modified": ["Pool.sol", "Factory.sol"]},
        ]
    }
    targets = prepare_diff_targets(Path("/dummy"), provenance=prov)
    assert len(targets) == 2
    assert targets[0].reference == "openzeppelin/contracts@4.9.0"
    assert targets[1].modifiedFiles == ["Pool.sol", "Factory.sol"]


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


# ── 4B.6 attack checklist generation ────────────────────────────────────


def test_objectives_count() -> None:
    assert len(_OBJECTIVES) == 12


def test_generate_attack_checklist() -> None:
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": [{"name": "Vault"}, {"name": "Router"}]},
    )
    assert len(checklist) == 24  # 2 contracts × 12 objectives
    vault_items = [c for c in checklist if c.contract == "Vault"]
    assert len(vault_items) == 12
    objectives = {c.objective for c in vault_items}
    assert objectives == set(range(1, 13))


def test_generate_attack_checklist_empty() -> None:
    checklist = generate_attack_checklist()
    assert checklist == []


def test_generate_attack_checklist_string_contracts() -> None:
    checklist = generate_attack_checklist(
        attack_surface={"topRiskContracts": ["Vault"]},
    )
    assert len(checklist) == 12
    assert checklist[0].contract == "Vault"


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
