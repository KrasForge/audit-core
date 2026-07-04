"""Golden fixtures for the ERC4626 vault detectors (#376)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.vault_scan import find_vault_issues

INFLATION = """
contract Vault is ERC4626 {
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = assets * totalSupply() / totalAssets();
        _mint(msg.sender, shares);
    }
}
"""

MITIGATED = """
contract Vault is ERC4626 {
    uint8 private constant _decimalsOffset = 3;
    function deposit(uint256 assets) external returns (uint256 shares) {
        shares = assets * totalSupply() / totalAssets();
        _mint(msg.sender, shares);
    }
}
"""

PREVIEW_ROUNDING = """
contract Vault {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewMint(uint256 shares) public view returns (uint256) {
        return shares * totalAssets() / totalSupply();
    }
}
"""

PREVIEW_ROUNDS_UP = """
contract Vault {
    function totalAssets() public view returns (uint256) { return 1; }
    function convertToShares(uint256 a) public view returns (uint256) { return a; }
    function previewMint(uint256 shares) public view returns (uint256) {
        return mulDivUp(shares, totalAssets(), totalSupply());
    }
}
"""

# Not a vault at all: no ERC4626 markers.
NOT_A_VAULT = """
contract Token {
    function transfer(address to, uint256 amount) external { balance[to] += amount; }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_vault_issues([("V.sol", src)])}


def test_inflation_attack_flagged():
    assert "inflation-attack" in _shapes(INFLATION)


def test_mitigated_vault_quiet_for_inflation():
    assert "inflation-attack" not in _shapes(MITIGATED)


def test_preview_rounding_down_flagged():
    assert "preview-rounding" in _shapes(PREVIEW_ROUNDING)


def test_preview_rounds_up_quiet():
    assert "preview-rounding" not in _shapes(PREVIEW_ROUNDS_UP)


def test_non_vault_ignored():
    assert _shapes(NOT_A_VAULT) == set()
