"""Tests for the taxonomy → invariant/harness derivation engine (#1986)."""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
    run_invariant_derivation,
)
from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    Invariant,
    _augment_with_derivation,
)
from audit_core.render import render

VAULT = """
pragma solidity ^0.8.20;
contract Vault is ERC4626 {
    function convertToAssets(uint256 s) public view returns (uint256) {}
    function convertToShares(uint256 a) public view returns (uint256) {}
    function totalAssets() public view returns (uint256) {}
    function totalSupply() public view returns (uint256) {}
    function balanceOf(address a) public view returns (uint256) {}
    function deposit(uint256 a) external {}
}
"""

VAULT_WITH_VIRTUAL_SHARES = VAULT.replace(
    "function deposit(uint256 a) external {}",
    "uint8 private _decimalsOffset = 6;\n    function deposit(uint256 a) external {}",
)

AMM = """
pragma solidity ^0.8.20;
contract Pair {
    function reserve0() public view returns (uint112) {}
    function reserve1() public view returns (uint112) {}
    function kLast() public view returns (uint256) {}
    function swap(uint256 a) external {}
}
"""

PLAIN = """
pragma solidity ^0.8.20;
contract Counter { uint256 public n; function inc() external { n++; } }
"""

CROSS_CHAIN = """
pragma solidity ^0.8.20;
contract Bridge {
    function _lzReceive(bytes calldata payload) internal {}
    function send(uint256 amount) external {}
}
"""

ORACLE = """
pragma solidity ^0.8.20;
interface AggregatorV3Interface { function latestRoundData() external view returns (uint256); }
contract Lender {
    AggregatorV3Interface feed;
    function price() external view returns (uint256) { return feed.latestRoundData(); }
    function borrow(uint256 a) external {}
}
"""


def _ids(res, contract: str | None = None) -> set[str]:
    return {
        i.id for i in res.candidateInvariants
        if contract is None or i.contract == contract
    }


def test_vault_derives_solvency_and_inflation() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        value_flow={"tokenSurface": {"feeOnTransfer": True}},
    )
    assert res.status == "run"
    ids = _ids(res, "Vault")
    # ERC-4626 vault accounting invariants (machine-checkable) fire.
    assert "erc4626_share_solvency" in ids
    assert "erc4626_no_free_value" in ids
    assert "erc20_balance_within_supply" in ids
    # First-depositor inflation candidate (negation-as-failure: no virtual shares).
    assert "vault_inflation_first_depositor" in ids
    # Fee-on-transfer share-price candidate (needs the value-flow signal).
    assert "share_price_monotone" in ids


def test_machine_checkable_candidates_carry_a_compiling_expression() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    solvency = next(i for i in res.candidateInvariants if i.id == "erc4626_share_solvency")
    assert solvency.machineCheckable is True
    assert solvency.expression == (
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()")
    # It records the preconditions that fired (why-provenance).
    assert "is_erc4626(\"Vault\")" in solvency.preconditions
    assert any("convertToAssets" in p for p in solvency.preconditions)


def test_candidates_are_ranked_by_severity_desc() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    sevs = [i.severity for i in res.candidateInvariants]
    assert sevs == sorted(sevs, reverse=True)
    assert res.candidateInvariants[0].severity == 9


def test_virtual_shares_suppresses_inflation_candidate() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT_WITH_VIRTUAL_SHARES)])
    assert "vault_inflation_first_depositor" not in _ids(res, "Vault")
    # The solvency invariant still fires — only the negation-gated one is suppressed.
    assert "erc4626_share_solvency" in _ids(res, "Vault")


def test_amm_derives_constant_product() -> None:
    res = run_invariant_derivation(Path("."), [("src/Pair.sol", AMM)])
    inv = next(i for i in res.candidateInvariants if i.id == "amm_constant_product")
    assert inv.machineCheckable is True
    assert inv.expression == "target.reserve0() * target.reserve1() >= target.kLast()"


def test_plain_contract_yields_no_target() -> None:
    res = run_invariant_derivation(Path("."), [("src/Counter.sol", PLAIN)])
    assert res.status == "no-target"
    assert res.candidateInvariants == []


def test_cross_chain_derives_conservation_and_relay_harness() -> None:
    res = run_invariant_derivation(Path("."), [("src/Bridge.sol", CROSS_CHAIN)])
    assert "cross_chain_value_conservation" in _ids(res, "Bridge")
    skeletons = {h.skeleton for h in res.candidateHarnesses if h.contract == "Bridge"}
    assert "two-instance-relay" in skeletons


def test_oracle_consumer_derives_price_bounds() -> None:
    res = run_invariant_derivation(Path("."), [("src/Lender.sol", ORACLE)])
    assert "oracle_price_bounds" in _ids(res, "Lender")


def test_test_and_mock_files_are_skipped() -> None:
    res = run_invariant_derivation(
        Path("."),
        [("test/Vault.t.sol", VAULT), ("src/mocks/MockVault.sol", VAULT)],
    )
    assert res.status == "no-target"


def test_fact_sources_recorded() -> None:
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", VAULT)],
        fingerprint={"upgradeModel": "uups"},
        value_flow={"tokenSurface": {"feeOnTransfer": False}},
    )
    assert res.factSources == ["source", "fingerprint", "value-flow"]


def test_gen_invariants_folds_derived_expression_for_target_only() -> None:
    derivation = {
        "candidateInvariants": [
            {"id": "erc4626_share_solvency", "contract": "Vault",
             "machineCheckable": True, "expression": "target.x() <= target.y()",
             "description": "solvency"},
            {"id": "amm_constant_product", "contract": "OtherPair",
             "machineCheckable": True, "expression": "target.a() >= target.b()",
             "description": "cp"},
            {"id": "share_price_monotone", "contract": "Vault",
             "machineCheckable": False, "expression": "", "description": "descriptive"},
        ],
    }
    merged = _augment_with_derivation([], derivation, "Vault")
    ids = {i.id for i in merged}
    # Machine-checkable candidate for the target contract is folded in.
    assert "erc4626_share_solvency" in ids
    # A candidate for another contract is not.
    assert "amm_constant_product" not in ids
    # A descriptive (non-machine-checkable) candidate is not folded as an assertion.
    assert "share_price_monotone" not in ids


def test_gen_invariants_derivation_dedupes_existing_expression() -> None:
    existing = [Invariant("lib_solvency", "target.x() <= target.y()", "from library")]
    derivation = {
        "candidateInvariants": [
            {"id": "erc4626_share_solvency", "contract": "Vault",
             "machineCheckable": True, "expression": "target.x() <= target.y()",
             "description": "solvency"},
        ],
    }
    merged = _augment_with_derivation(existing, derivation, "Vault")
    # Same expression already present → not duplicated.
    assert len(merged) == 1


def test_renderer_produces_markdown() -> None:
    res = run_invariant_derivation(Path("."), [("src/Vault.sol", VAULT)])
    md = render("invariant-derivation.json", res.to_dict())
    assert "Invariant / Harness Derivation" in md
    assert "Candidate invariants" in md
    assert "erc4626_share_solvency" in md


def test_mcp_tool_and_cli_subcommand_registered() -> None:
    from audit_core.cli import _subparser_action, build_parser
    from audit_core.mcp_server import mcp

    assert "derive_invariants" in mcp._tool_manager._tools
    sub = _subparser_action(build_parser(include_packs=False))
    assert "derive-invariants" in sub.choices


# ── Phase 5 review: derivation source-map scoping (#2312) ────────────────


def test_mock_source_does_not_shadow_the_real_contract():
    # `extract_facts` skips test/mock/script paths, but `source_by_contract` was
    # built over ALL sources — so `test/mocks/Vault.sol` (the later entry) won
    # the dict and a derived invariant's expression was bound against the MOCK's
    # getters rather than the real target's. (#2312)
    real = (
        "contract Vault is ERC4626 {\n"
        "    function totalAssets() public view returns (uint256) {}\n"
        "    function convertToAssets(uint256 s) public view returns (uint256) {}\n"
        "    function convertToShares(uint256 a) public view returns (uint256) {}\n"
        "    function totalSupply() public view returns (uint256) {}\n"
        "}\n"
    )
    mock = "contract Vault {\n    function nothing() external {}\n}\n"
    res = run_invariant_derivation(
        Path("."), [("src/Vault.sol", real), ("test/mocks/Vault.sol", mock)])
    checkable = [c for c in res.candidateInvariants if c.machineCheckable]
    assert checkable, "the real source must still bind machine-checkable expressions"
    assert all("totalAssets" in c.expression or "convert" in c.expression
               for c in checkable if c.contract == "Vault")


def test_nameless_source_creates_no_empty_key():
    res = run_invariant_derivation(
        Path("."), [("src/notes.sol", "// no contract here\n")])
    assert res.status == "no-target"
