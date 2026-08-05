"""Tests for seeding protocol-type library invariants (#401).

Previously exercised through ``gen_invariants``, which was removed after
encoding 0 of 2705 properties across ten engagements (#3313). The seeding
itself survives — ``scribble_instrument`` uses it — so the coverage is
repointed at the helper rather than deleted with the tool.
"""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    _augment_with_library,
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


def test_vault_seeds_real_assertions():
    invs = _augment_with_library([], VAULT)
    ids = {i.id for i in invs}
    assert "erc4626_share_solvency" in ids
    expr = next(i.expression for i in invs if i.id == "erc4626_share_solvency")
    # a real assertion, not a TODO stub
    assert expr == (
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()")


def test_non_vault_source_seeds_nothing_erc4626():
    invs = _augment_with_library([], "contract Plain { }")
    assert "erc4626_share_solvency" not in {i.id for i in invs}


def test_artefact_invariants_are_not_duplicated():
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import Invariant

    existing = [Invariant(
        "my_solvency",
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()",
        "supplied by the artefact",
    )]
    invs = _augment_with_library(existing, VAULT)
    exprs = [i.expression for i in invs]
    assert exprs.count(
        "target.convertToAssets(target.totalSupply()) <= target.totalAssets()") == 1
    # the artefact's own id wins over the library's
    ids = {i.id for i in invs}
    assert "my_solvency" in ids
    assert "erc4626_share_solvency" not in ids
