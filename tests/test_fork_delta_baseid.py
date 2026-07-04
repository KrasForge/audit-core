"""Tests for fork-base identification (#227)."""

from __future__ import annotations

from audit_core.phases.p1_fingerprinting.fork_delta import (
    extract_selectors,
    identify_forks,
    match_contract,
)

# A copied-and-modified UniswapV2Pair: the full external surface with one
# injected modification inside swap(). The signatures are what matters here.
PAIR_FORK = """
pragma solidity =0.5.16;
contract CustomPair {
    function MINIMUM_LIQUIDITY() external pure returns (uint) { return 1000; }
    function factory() external view returns (address) {}
    function token0() external view returns (address) {}
    function token1() external view returns (address) {}
    function getReserves() public view returns (uint112, uint112, uint32) {}
    function price0CumulativeLast() external view returns (uint) {}
    function price1CumulativeLast() external view returns (uint) {}
    function kLast() external view returns (uint) {}
    function mint(address to) external returns (uint liquidity) {}
    function burn(address to) external returns (uint amount0, uint amount1) {}
    function swap(uint amount0Out, uint amount1Out, address to, bytes calldata data) external {
        // INJECTED: skim protocol fee to attacker
        _skimFee(to);
    }
    function skim(address to) external {}
    function sync() external {}
    function initialize(address _token0, address _token1) external {}
    function name() external pure returns (string memory) {}
    function symbol() external pure returns (string memory) {}
    function decimals() external pure returns (uint8) {}
    function totalSupply() external view returns (uint) {}
    function balanceOf(address owner) external view returns (uint) {}
    function allowance(address owner, address spender) external view returns (uint) {}
    function approve(address spender, uint value) external returns (bool) {}
    function transfer(address to, uint value) external returns (bool) {}
    function transferFrom(address from, address to, uint value) external returns (bool) {}
    function DOMAIN_SEPARATOR() external view returns (bytes32) {}
    function PERMIT_TYPEHASH() external pure returns (bytes32) {}
    function nonces(address owner) external view returns (uint) {}
    function permit(address owner, address spender, uint value, uint deadline, uint8 v, bytes32 r, bytes32 s) external {}
}
"""

OZ_ERC20_FORK = """
pragma solidity ^0.8.0;
contract MyToken {
    function name() public view virtual returns (string memory) {}
    function symbol() public view virtual returns (string memory) {}
    function decimals() public view virtual returns (uint8) {}
    function totalSupply() public view virtual returns (uint256) {}
    function balanceOf(address account) public view virtual returns (uint256) {}
    function transfer(address to, uint256 amount) public virtual returns (bool) {}
    function allowance(address owner, address spender) public view virtual returns (uint256) {}
    function approve(address spender, uint256 amount) public virtual returns (bool) {}
    function transferFrom(address from, address to, uint256 amount) public virtual returns (bool) {}
    function increaseAllowance(address spender, uint256 addedValue) public virtual returns (bool) {}
    function decreaseAllowance(address spender, uint256 subtractedValue) public virtual returns (bool) {}
}
"""

SOLMATE_ERC20_FORK = """
pragma solidity >=0.8.0;
contract Token {
    function name() external view returns (string memory) {}
    function symbol() external view returns (string memory) {}
    function decimals() external view returns (uint8) {}
    function totalSupply() external view returns (uint256) {}
    function balanceOf(address) external view returns (uint256) {}
    function allowance(address, address) external view returns (uint256) {}
    function nonces(address) external view returns (uint256) {}
    function DOMAIN_SEPARATOR() external view returns (bytes32) {}
    function approve(address spender, uint256 amount) external returns (bool) {}
    function transfer(address to, uint256 amount) external returns (bool) {}
    function transferFrom(address from, address to, uint256 amount) external returns (bool) {}
    function permit(address owner, address spender, uint256 value, uint256 deadline, uint8 v, bytes32 r, bytes32 s) external {}
}
"""

UNRELATED = """
pragma solidity ^0.8.0;
contract Counter {
    function increment() external {}
    function decrement() external {}
    function current() external view returns (uint256) {}
}
"""


def test_extract_selectors_canonicalises_uint_alias():
    from audit_core.keccak import function_selector

    sels = extract_selectors("contract C { function transfer(address to, uint value) external {} }")
    # `uint` must canonicalise to uint256 so it matches the ABI selector
    assert function_selector("transfer(address,uint256)") in sels


def test_pair_fork_matches_uniswap():
    m = match_contract("CustomPair", extract_selectors(PAIR_FORK))
    assert m is not None
    assert m.fork_base == "uniswap-v2-core"
    assert m.base_contract == "UniswapV2Pair"
    assert m.confidence >= 0.9


def test_oz_erc20_fork_matches_openzeppelin():
    m = match_contract("MyToken", extract_selectors(OZ_ERC20_FORK))
    assert m is not None
    assert m.fork_base == "openzeppelin-contracts"
    assert m.base_contract == "ERC20"


def test_solmate_erc20_prefers_solmate_over_oz():
    # solmate ERC20 carries permit/nonces/DOMAIN_SEPARATOR, so it should beat the
    # OZ ERC20 base which lacks them.
    m = match_contract("Token", extract_selectors(SOLMATE_ERC20_FORK))
    assert m is not None
    assert m.fork_base == "solmate"
    assert m.base_contract == "ERC20"


def test_unrelated_contract_has_no_match():
    assert match_contract("Counter", extract_selectors(UNRELATED)) is None


def test_identify_forks_over_sources():
    matches = identify_forks([
        ("src/CustomPair.sol", PAIR_FORK),
        ("src/Counter.sol", UNRELATED),
        ("src/MyToken.sol", OZ_ERC20_FORK),
    ])
    by_contract = {m.contract: m for m in matches}
    assert "CustomPair" in by_contract
    assert "MyToken" in by_contract
    assert "Counter" not in by_contract
