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


# -- yield-tokenization (class 30) & router (class 31) -----------------------

YIELD_TOK = """
contract PendleYT {
    function exchangeRate() external view returns (uint256) { return _rate; }
    function pyIndexStored() external view returns (uint256) { return _index; }
    function redeemPY(address r) external returns (uint256) { return 0; }
}
"""

ROUTER = """
contract Router {
    function swapExactTokensForTokens(
        uint256 amountIn, uint256 minOut, address[] calldata path, address to
    ) external returns (uint256[] memory) {}
    function multicall(bytes[] calldata data) external {}
}
"""


def test_yield_tokenization_emits_rate_and_index():
    ids = _ids(YIELD_TOK)
    assert "yield_sy_exchange_rate_positive" in ids
    assert "yield_accrual_index_positive" in ids


def test_router_emits_no_leftover_native():
    assert _ids(ROUTER) == {"router_no_leftover_native"}


def test_yield_and_router_expressions_reference_target():
    for src in (YIELD_TOK, ROUTER):
        invs = library_invariants(src)
        assert invs
        for inv in invs:
            assert inv.expression.strip(), inv.id
            assert "target" in inv.expression


# -- PSM (taxonomy 14.14) & vault-strategy (14.15) ---------------------------

PSM = """
contract PSM {
    function sellGem(address usr, uint256 gemAmt) external {}
    function buyGem(address usr, uint256 gemAmt) external {}
    function tin() external view returns (uint256) { return _tin; }
    function tout() external view returns (uint256) { return _tout; }
    function debt() external view returns (uint256) { return _debt; }
    function line() external view returns (uint256) { return _line; }
}
"""

VAULT_STRATEGY = """
contract Vault {
    function totalAssets() public view returns (uint256) { return _idle + _debt; }
    function totalIdle() public view returns (uint256) { return _idle; }
    function totalDebt() public view returns (uint256) { return _debt; }
    function pricePerShare() external view returns (uint256) { return _pps; }
    function withdrawalQueue(uint256 i) external view returns (address) {}
    function report(uint256 gain, uint256 loss) external returns (uint256) {}
}
"""

# -- ve-token decay / lock math (class 10.7) ---------------------------------

# A Curve VotingEscrow-family lock: a decaying voting-power balance (bias/slope
# checkpoints), a global totalSupply bias, and the running locked-token `supply`
# the power decays toward. Recognised by ve-specific markers, not the generic
# balanceOf/totalSupply it shares with any ERC20 governance token.
VETOKEN = """
contract VotingEscrow {
    struct LockedBalance { int128 amount; uint256 end; }
    uint256 public supply;
    mapping(address => LockedBalance) public locked;
    function balanceOf(address a) public view returns (uint256) { return _bias(a); }
    function totalSupply() public view returns (uint256) { return _supplyBias(); }
    function create_lock(uint256 v, uint256 unlockTime) external {}
    function increase_amount(uint256 v) external {}
    function increase_unlock_time(uint256 unlockTime) external {}
}
"""


def test_psm_emits_fee_and_debt_ceiling():
    ids = _ids(PSM)
    assert "psm_swap_fee_within_bounds" in ids
    assert "psm_debt_within_ceiling" in ids


def test_psm_fee_check_bounds_both_directions():
    inv = next(i for i in library_invariants(PSM)
               if i.id == "psm_swap_fee_within_bounds")
    assert "target.tin() <= 1e18" in inv.expression
    assert "target.tout() <= 1e18" in inv.expression
    debt = next(i for i in library_invariants(PSM)
                if i.id == "psm_debt_within_ceiling")
    assert debt.expression == "target.debt() <= target.line()"


def test_vault_strategy_emits_conservation_debt_and_pps():
    ids = _ids(VAULT_STRATEGY)
    assert "vaultstrategy_assets_conservation" in ids
    assert "vaultstrategy_debt_within_assets" in ids
    assert "vaultstrategy_price_per_share_positive" in ids


def test_vault_strategy_conservation_expression():
    inv = next(i for i in library_invariants(VAULT_STRATEGY)
               if i.id == "vaultstrategy_assets_conservation")
    assert inv.expression == (
        "target.totalAssets() == target.totalIdle() + target.totalDebt()")


def test_psm_and_vault_strategy_expressions_reference_target():
    for src in (PSM, VAULT_STRATEGY):
        invs = library_invariants(src)
        assert invs
        for inv in invs:
            assert inv.expression.strip(), inv.id
            assert "target" in inv.expression


def test_plain_contract_yields_no_psm_or_strategy():
    ids = _ids(PLAIN)
    assert not any(i.startswith(("psm_", "vaultstrategy_")) for i in ids)


def test_vetoken_emits_decay_bias_and_conservation():
    ids = _ids(VETOKEN)
    assert "vetoken_voting_power_within_deposit" in ids
    assert "vetoken_global_bias_no_drift" in ids
    assert "vetoken_lock_conservation" in ids


def test_vetoken_expressions_compile_over_target():
    by_id = {i.id: i for i in library_invariants(VETOKEN)}
    # (a) decay: user voting power is bounded by the locked deposit base.
    assert (by_id["vetoken_voting_power_within_deposit"].expression
            == "target.balanceOf(address(this)) <= target.supply()")
    # (b) bias/slope: global bias never drifts above the locked base.
    assert (by_id["vetoken_global_bias_no_drift"].expression
            == "target.totalSupply() <= target.supply()")
    # (c) conservation: a single account's power never exceeds the global bias.
    assert (by_id["vetoken_lock_conservation"].expression
            == "target.balanceOf(address(this)) <= target.totalSupply()")
    for inv in by_id.values():
        assert "target" in inv.expression


def test_vetoken_suppresses_generic_erc20_balance_bound():
    # A ve-token has balanceOf/totalSupply, but its lock-conservation invariant
    # already carries that exact bound with ve-appropriate framing, so the
    # generic ERC20 template must not also emit a byte-identical duplicate.
    ids = _ids(VETOKEN)
    assert "erc20_balance_within_supply" not in ids
    exprs = [i.expression for i in library_invariants(VETOKEN)]
    assert len(exprs) == len(set(exprs))  # no duplicate assertions


def test_vetoken_instance_name_is_configurable():
    invs = library_invariants(VETOKEN, instance="ve")
    assert invs
    for inv in invs:
        assert inv.expression.startswith("ve.")
        assert "target" not in inv.expression


def test_plain_governance_token_is_not_treated_as_vetoken():
    # A plain ERC20 governance token (balanceOf/totalSupply, no lock markers)
    # keeps the generic ERC20 bound and emits no ve template.
    ids = _ids(ERC20)
    assert ids == {"erc20_balance_within_supply"}
