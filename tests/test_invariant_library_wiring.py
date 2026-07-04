"""Tests for seeding library invariants into gen-invariants (#401)."""

from __future__ import annotations

from pathlib import Path

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    generate_from_repo,
)

VAULT = """
contract Vault is ERC4626 {
    function totalAssets() public view returns (uint256) { return _assets; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function convertToAssets(uint256 s) public view returns (uint256) { return s; }
    function deposit(uint256 assets, address to) external returns (uint256) { return assets; }
    function withdraw(uint256 assets, address to, address o) external returns (uint256) { return assets; }
}
"""


def _suite(repo: Path) -> str:
    return (repo / "test" / "audit-core" / "Invariants.t.sol").read_text()


def test_vault_seeds_real_assertions(tmp_path):
    manifest = generate_from_repo(tmp_path, [("src/Vault.sol", VAULT)])
    assert manifest["status"] == "generated"
    assert "erc4626_share_solvency" in manifest["invariants"]
    suite = _suite(tmp_path)
    # a real assertion, not a TODO stub
    assert 'assertTrue(target.convertToAssets(target.totalSupply()) <= target.totalAssets(),' in suite
    assert "// TODO" not in suite


def test_seed_library_can_be_disabled(tmp_path):
    manifest = generate_from_repo(
        tmp_path, [("src/Vault.sol", VAULT)], seed_library=False)
    assert manifest["invariants"] == []


def test_artefact_invariants_are_not_duplicated(tmp_path):
    # supply the same expression the library would add; it must appear once
    data = {"invariants": [
        {"id": "my_solvency",
         "expression": "target.convertToAssets(target.totalSupply()) <= target.totalAssets()"},
    ]}
    manifest = generate_from_repo(tmp_path, [("src/Vault.sol", VAULT)], data)
    suite = _suite(tmp_path)
    assert suite.count(
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()") == 1
    # the library's own id is dropped in favour of the artefact one
    assert "my_solvency" in manifest["invariants"]
    assert "erc4626_share_solvency" not in manifest["invariants"]
