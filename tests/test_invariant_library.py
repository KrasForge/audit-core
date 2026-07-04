"""Tests for the protocol-type invariant library (#400)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_library import library_invariants

VAULT = """
contract Vault is ERC4626 {
    function totalAssets() public view returns (uint256) { return _assets; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function convertToAssets(uint256 s) public view returns (uint256) { return s; }
}
"""

ERC20 = """
contract Token {
    function totalSupply() public view returns (uint256) { return _supply; }
    function balanceOf(address a) public view returns (uint256) { return _bal[a]; }
    function transfer(address to, uint256 v) external returns (bool) { return true; }
}
"""

AMM = """
contract Pair {
    function reserve0() public view returns (uint112) { return _r0; }
    function reserve1() public view returns (uint112) { return _r1; }
    function kLast() public view returns (uint256) { return _kLast; }
}
"""

LENDING = """
contract Market {
    function totalBorrows() public view returns (uint256) { return _borrows; }
    function totalSupply() public view returns (uint256) { return _supply; }
}
"""

PLAIN = """
contract Counter {
    uint256 public count;
    function inc() external { count += 1; }
}
"""


def _ids(src: str) -> set[str]:
    return {i.id for i in library_invariants(src)}


def test_vault_emits_erc4626_and_erc20():
    ids = _ids(VAULT)
    assert "erc4626_share_solvency" in ids
    assert "erc4626_no_free_value" in ids
    assert "erc20_balance_within_supply" in ids


def test_erc20_emits_supply_bound():
    assert _ids(ERC20) == {"erc20_balance_within_supply"}


def test_amm_emits_constant_product():
    assert "amm_constant_product" in _ids(AMM)


def test_lending_emits_solvency():
    assert "lending_borrows_le_supply" in _ids(LENDING)


def test_plain_contract_yields_nothing():
    assert library_invariants(PLAIN) == []


def test_every_invariant_carries_an_expression():
    for src in (VAULT, ERC20, AMM, LENDING):
        for inv in library_invariants(src):
            assert inv.expression.strip(), inv.id
            assert "target." in inv.expression


def test_instance_name_is_configurable():
    invs = library_invariants(ERC20, instance="vault")
    assert invs[0].expression.startswith("vault.")
