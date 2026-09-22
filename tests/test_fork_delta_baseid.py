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


# A governance token that *embeds* the plain ERC20 surface but is not a fork of
# any ERC20 base: Compound's Comp.sol (shipped as `Blo.sol` in the Based Loans
# fork). Delegation and vote checkpoints are the half of the surface that
# identifies the real upstream.
GOVERNANCE_TOKEN_CONTAINING_ERC20 = """
pragma solidity 0.6.12;
contract Blo {
    function name() external view returns (string memory) {}
    function symbol() external view returns (string memory) {}
    function decimals() external view returns (uint8) {}
    function totalSupply() external view returns (uint) {}
    function balanceOf(address account) external view returns (uint) {}
    function allowance(address account, address spender) external view returns (uint) {}
    function approve(address spender, uint rawAmount) external returns (bool) {}
    function transfer(address dst, uint rawAmount) external returns (bool) {}
    function transferFrom(address src, address dst, uint rawAmount) external returns (bool) {}
    function nonces(address account) external view returns (uint) {}
    function delegate(address delegatee) public {}
    function delegateBySig(address delegatee, uint nonce, uint expiry, uint8 v, bytes32 r, bytes32 s) public {}
    function getCurrentVotes(address account) external view returns (uint96) {}
    function getPriorVotes(address account, uint blockNumber) public view returns (uint96) {}
    function checkpoints(address account, uint32 index) external view returns (uint32, uint96) {}
    function numCheckpoints(address account) external view returns (uint32) {}
    function delegates(address account) external view returns (address) {}
    function DELEGATION_TYPEHASH() external view returns (bytes32) {}
    function DOMAIN_TYPEHASH() external view returns (bytes32) {}
}
"""
# Deliberately carries no permit()/DOMAIN_SEPARATOR: Compound's Comp.sol signs
# delegation (delegateBySig), not approvals, so 10 of solmate ERC20's 12
# selectors are present out of a 19-selector surface — matching the real file.


def test_embedded_erc20_surface_is_not_attributed_to_an_erc20_base(monkeypatch):
    """A base that explains a minority of the target is not its lineage.

    Coverage used to run one way only, so this contract matched solmate ERC20 at
    0.833 (10 of solmate's 12 selectors) even though the base accounts for barely
    half of its own surface, and all three ERC20-shaped bases matched it —
    solmate won the tie by 0.014. Attributing it sends a reviewer to diff against
    upstream the target never derived from.

    The registry is narrowed to the ERC20-shaped bases so this asserts the guard
    itself: with the true base absent, the honest answer is *no* base, not the
    least-bad one. (With compound-v2 present it resolves correctly — see below.)
    """
    from audit_core.phases.p1_fingerprinting import fork_delta as fd

    narrowed = tuple(b for b in fd.load_fork_bases() if b.name != "compound-v2")
    monkeypatch.setattr(fd, "load_fork_bases", lambda: narrowed)

    m = fd.match_contract("Blo", extract_selectors(GOVERNANCE_TOKEN_CONTAINING_ERC20))
    assert m is None, f"expected no confident base, got {m.fork_base}/{m.base_contract}"


def test_governance_token_attributes_to_its_real_base():
    """With the true upstream registered, the same contract resolves correctly.

    The bidirectional floor is what makes this a clean win rather than a tie
    against the ERC20 bases: Comp explains the whole surface (1.0/1.0) while the
    ERC20 bases explain about half.
    """
    m = match_contract("Blo", extract_selectors(GOVERNANCE_TOKEN_CONTAINING_ERC20))
    assert m is not None
    assert m.fork_base == "compound-v2"
    assert m.base_contract == "Comp"
    assert m.target_coverage >= 0.9


def test_comptroller_resolves_to_the_generation_it_forked():
    """Compound ships G1..G7 beside Comptroller.sol; the fork's base is a sibling.

    Registering the variants lets coverage discriminate them, which is what a
    minimum-diff variant search would otherwise have to do by hand: on the Based
    Loans fork this picks ComptrollerG5, the generation whose delta is 91 lines
    against 385 for Comptroller.sol at HEAD.

    The surface is built as G5's plus the one function the fork adds
    (``_setCompAddress``), which is what the real target's Comptroller exposes —
    so the assertion is that G5 beats its sibling generations, not that a
    contract matches itself.
    """
    from audit_core.phases.p1_fingerprinting.fork_delta import (
        _selectors_for,
        fork_base_index,
    )

    base = fork_base_index()["compound-v2@b9b1403"]
    g5 = next(c for c in base.contracts if c.name == "ComptrollerG5")
    forked = _selectors_for(g5.signatures + ("_setCompAddress(address)",))

    m = match_contract("Comptroller", forked)
    assert m is not None
    assert m.fork_base == "compound-v2"
    assert m.base_contract == "ComptrollerG5", (
        f"expected the G5 generation, got {m.base_contract}"
    )
    assert not m.alternatives, f"G5 should win outright, ties: {m.alternatives}"


def test_genuine_forks_score_high_in_both_directions():
    """The guard must not cost anything on a real fork."""
    for label, src in (
        ("uniswap", PAIR_FORK),
        ("oz-erc20", OZ_ERC20_FORK),
        ("solmate-erc20", SOLMATE_ERC20_FORK),
    ):
        m = match_contract(label, extract_selectors(src))
        assert m is not None, f"{label} lost its attribution"
        assert m.confidence >= 0.6, f"{label} forward coverage regressed"
        assert m.target_coverage >= 0.6, f"{label} reverse coverage {m.target_coverage}"


# A WETH9 derivative: the ERC-20 core surface plus deposit()/withdraw(uint).
# `pragma >=0.4.22 <0.6`, no OZ import, no `_transfer`/`_mint` internals, a
# `function() external payable` fallback and `wad`-named amounts — nothing about
# it descends from OpenZeppelin, whose 4.9 ERC20 needs `^0.8.0` to compile at all.
WETH9_DERIVATIVE = """
pragma solidity >=0.4.22 <0.6;
contract WCBTC9 {
    string public name = "Wrapped Citrea Bitcoin";
    string public symbol = "WCBTC";
    uint8 public decimals = 18;
    mapping (address => uint) public balanceOf;
    mapping (address => mapping (address => uint)) public allowance;
    function() external payable { deposit(); }
    function deposit() public payable { balanceOf[msg.sender] += msg.value; }
    function withdraw(uint wad) public { balanceOf[msg.sender] -= wad; }
    function totalSupply() public view returns (uint) { return address(this).balance; }
    function approve(address guy, uint wad) public returns (bool) { return true; }
    function transfer(address dst, uint wad) public returns (bool) { return true; }
    function transferFrom(address src, address dst, uint wad) public returns (bool) { return true; }
}
"""


def test_plain_erc20_surface_alone_is_not_a_lineage():
    """Conformance to ERC-20 is not descent from an ERC-20 base.

    `_MIN_COVERAGE` / `_MIN_TARGET_COVERAGE` are fractions and say nothing about
    *which* selectors matched, so this WETH9 derivative was reported as a fork of
    openzeppelin-contracts@4.9/ERC20 at 0.8182 in both directions — on the nine
    ERC-20 functions every token declares, with OZ's own
    increaseAllowance/decreaseAllowance the two that did not match.
    """
    m = match_contract("WCBTC9", extract_selectors(WETH9_DERIVATIVE))
    assert m is None, f"expected no confident base, got {m.fork_base}/{m.base_contract}"


def test_distinctiveness_gate_keeps_real_erc20_forks():
    """The gate must cost nothing where the overlap does identify the base."""
    for label, src, base in (
        ("oz-erc20", OZ_ERC20_FORK, "openzeppelin-contracts"),
        ("solmate-erc20", SOLMATE_ERC20_FORK, "solmate"),
    ):
        m = match_contract(label, extract_selectors(src))
        assert m is not None, f"{label} lost its attribution"
        assert m.fork_base == base
