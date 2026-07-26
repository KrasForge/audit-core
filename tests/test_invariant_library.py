"""Tests for the protocol-type invariant library (#400)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import _ACTORS
from audit_core.phases.p5_dynamic_analysis.invariant_library import (
    _has_getter,
    library_invariants,
)


def _holdings(instance: str = "target") -> str:
    """Rebuild the summed actor-balance expression the library emits (#1803)."""
    return " + ".join(f"{instance}.balanceOf(address({a}))" for a in _ACTORS)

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
    ) external payable returns (uint256[] memory) {}
    function multicall(bytes[] calldata data) external payable {}
    receive() external payable {}
}
"""

# The same router with no way to receive ETH: `address(target).balance == 0` can
# never be falsified there, so the invariant must be withheld rather than banked
# as a machine-checked tautology. (#2316)
ROUTER_NON_PAYABLE = """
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
    # (a) decay: the funded actors' voting power is bounded by the locked deposit
    # base — asserted over the transacting actor set, not address(this) (#1803).
    assert (by_id["vetoken_voting_power_within_deposit"].expression
            == f"{_holdings()} <= target.supply()")
    # (b) bias/slope: global bias never drifts above the locked base.
    assert (by_id["vetoken_global_bias_no_drift"].expression
            == "target.totalSupply() <= target.supply()")
    # (c) conservation: the funded actors' power never exceeds the global bias.
    assert (by_id["vetoken_lock_conservation"].expression
            == f"{_holdings()} <= target.totalSupply()")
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


# -- #1803 High: balance invariants assert over a transacting holder ----------


def test_balance_invariants_assert_over_funded_actors_not_test_contract():
    # In the generated Invariants.t.sol an invariant runs as a method of the test
    # contract, so `balanceOf(address(this))` is always 0 and the bound collapses
    # to `0 <= supply` — a vacuous PASS still counted as machine-checked. The
    # balance invariants must instead sum over the funded/pranked actor set so the
    # bound can actually fail. (#1803)
    erc20 = next(i for i in library_invariants(ERC20)
                 if i.id == "erc20_balance_within_supply")
    assert "address(this)" not in erc20.expression
    assert erc20.expression == f"{_holdings()} <= target.totalSupply()"

    ve = {i.id: i for i in library_invariants(VETOKEN)}
    for vid in ("vetoken_voting_power_within_deposit", "vetoken_lock_conservation"):
        expr = ve[vid].expression
        assert "address(this)" not in expr
        # every funded actor is summed into the bound
        for actor in _ACTORS:
            assert f"target.balanceOf(address({actor}))" in expr


# -- #1803 Medium: only public/external getters are emitted -------------------

# A vault-strategy target whose `totalDebt` exists only as an internal variable
# (and in a comment): the loose substring `_has` used to emit `target.totalDebt()`
# → "Member not found" / not visible → the whole suite build fails.
STRATEGY_INTERNAL_DEBT = """
// This vault tracks totalDebt across its strategies.
contract Vault {
    uint256 internal totalDebt;
    function totalAssets() public view returns (uint256) { return _a; }
    function totalIdle() public view returns (uint256) { return _idle; }
    function withdrawalQueue(uint256 i) external view returns (address) {}
    function report(uint256 g, uint256 l) external returns (uint256) {}
}
"""

# The same target but with `totalDebt` as a real public state variable — its
# compiler-generated getter IS callable, so conservation must be emitted.
STRATEGY_PUBLIC_DEBT = """
contract Vault {
    uint256 public totalDebt;
    function totalAssets() public view returns (uint256) { return _a; }
    function totalIdle() public view returns (uint256) { return _idle; }
    function withdrawalQueue(uint256 i) external view returns (address) {}
}
"""


def test_internal_var_is_not_emitted_as_getter():
    # `uint256 internal totalDebt;` (plus a comment mention) is not a callable
    # getter, so no emitted invariant may reference target.totalDebt(). (#1803)
    invs = library_invariants(STRATEGY_INTERNAL_DEBT)
    for inv in invs:
        assert "totalDebt" not in inv.expression, inv.id
    ids = {i.id for i in invs}
    assert "vaultstrategy_assets_conservation" not in ids
    assert "vaultstrategy_debt_within_assets" not in ids


def test_public_var_getter_is_detected():
    # Contrapositive: a public state variable's getter is callable, so the same
    # target with a *public* totalDebt does emit the conservation invariants.
    ids = _ids(STRATEGY_PUBLIC_DEBT)
    assert "vaultstrategy_assets_conservation" in ids
    assert "vaultstrategy_debt_within_assets" in ids


def test_has_getter_distinguishes_public_getters_from_noise():
    # Unit check of the getter predicate: public functions and public state vars
    # qualify; internal/private members and comment mentions do not. (#1803)
    src = """
    // totalDebt is described here in a comment;
    contract C {
        uint256 internal totalDebt;
        uint256 public totalIdle;
        mapping(address => uint256) public balances;
        function totalAssets() public view returns (uint256) {}
        function sharesToUnderlying(uint256 s) external view returns (uint256) {}
        function _helper() internal returns (uint256) { return totalDebt; }
        function secret() private view returns (uint256) {}
    }
    """
    assert _has_getter(src, "totalAssets")        # public function
    assert _has_getter(src, "sharesToUnderlying")  # external function w/ arg
    assert _has_getter(src, "totalIdle")          # public state variable
    # A public mapping's compiler-generated getter takes a KEY, so
    # `target.balances()` does not compile ("0 arguments given but expected
    # 1") and took the whole generated suite with it. #1803 covered
    # visibility; this is the arity half. (#2270)
    assert not _has_getter(src, "balances")
    assert not _has_getter(src, "totalDebt")       # internal var + comment only
    assert not _has_getter(src, "_helper")         # internal function
    assert not _has_getter(src, "secret")          # private function


# -- #1819 Med->Full: getter existence is scoped to the TARGET contract --------

# A sibling interface declares `totalBorrows`, but the deploy target `Market`
# does not — it only has `totalSupply`. The un-scoped `_has_getter` used to match
# the interface's getter and emit `target.totalBorrows()` for a member Market
# lacks → "Member not found" → the whole suite build fails.
SIBLING_INTERFACE = """
interface IExtra { function totalBorrows() external view returns (uint256); }
contract Market {
    function totalSupply() public view returns (uint256) { return _supply; }
    function borrow(uint256 amt) external {}
}
"""

# The same shape but the target itself carries both lending getters (plus an
# unrelated sibling interface for noise): scoping must not over-suppress a real
# target getter.
LENDING_WITH_SIBLING = """
interface IUnrelated { function somethingElse() external view returns (uint256); }
contract Market {
    function totalBorrows() public view returns (uint256) { return _b; }
    function totalSupply() public view returns (uint256) { return _s; }
    function borrow(uint256 amt) external {}
}
"""


def test_sibling_interface_getter_is_not_emitted():
    # A getter declared only on a SIBLING interface/contract must not drive a
    # `target.X()` emission — the target (Market) does not expose it. (#1819)
    invs = library_invariants(SIBLING_INTERFACE)
    for inv in invs:
        assert "totalBorrows" not in inv.expression, inv.id
    assert "lending_borrows_le_supply" not in {i.id for i in invs}
    # and the predicate itself, scoped to the target body, rejects the sibling
    # getter while accepting the target's own.
    assert not _has_getter(SIBLING_INTERFACE, "totalBorrows")  # sibling only
    assert _has_getter(SIBLING_INTERFACE, "totalSupply")       # on the target


def test_target_own_getters_still_emit_with_sibling_present():
    # Contrapositive: when the target itself exposes both lending getters, the
    # invariant is still emitted even though an unrelated sibling interface shares
    # the file — the scoping drops only foreign getters, not real ones. (#1819)
    ids = _ids(LENDING_WITH_SIBLING)
    assert "lending_borrows_le_supply" in ids


# ── Phase 5 review: invariant-library regressions ────────────────────────


def test_public_mapping_is_not_a_zero_arg_getter():
    # The public-state-variable branch matched a public mapping, so the library
    # emitted `target.queuedShares()` — "0 arguments given but expected 1" — and
    # `forge build` failed, taking the whole generated suite with it. #1803
    # covered visibility; this is the arity half of the same class. (#2270)
    src = """
    contract Pool {
        mapping(address => uint256) public queuedShares;
        uint256[] public tranches;
        uint256 public totalUnderlying;
        function totalShares() public view returns (uint256) {}
        function sharesToUnderlying(uint256 s) public view returns (uint256) {}
    }
    """
    assert not _has_getter(src, "queuedShares")
    assert not _has_getter(src, "tranches")
    assert _has_getter(src, "totalUnderlying")
    # and nothing emitted references the keyed members
    for inv in library_invariants(src):
        assert "queuedShares()" not in inv.expression
        assert "tranches()" not in inv.expression


def test_erc20_mention_in_a_comment_does_not_emit_getters():
    # `_is_erc20`/`_is_erc4626` classify on a loose textual match that does not
    # strip comments, and the emission site was not re-gated on the getters being
    # callable — so a file whose only `ERC20` is a comment got
    # `erc20_balance_within_supply` and `forge build` failed with
    # `Member "balanceOf" not found`. (#2315)
    src = """
    // this vault wraps an ERC20 asset
    contract Wrapper {
        function wrap(uint256 a) external {}
    }
    """
    assert "erc20_balance_within_supply" not in _ids(src)


def test_inherited_getters_are_still_trusted():
    # The loose classifier is load-bearing: `contract MyVault is ERC4626` with
    # the base in another file compiles clean, so the getter check is skipped
    # exactly when a base list is present. (#2315)
    assert "erc4626_share_solvency" in _ids(VAULT)
    assert "erc20_balance_within_supply" in _ids(VAULT)


def test_amm_with_a_burn_path_gets_a_burn_safe_invariant():
    # `reserve0 * reserve1 >= kLast` does not hold across a liquidity burn:
    # removing liquidity lowers k, and kLast is only refreshed when the protocol
    # fee is on — so fuzzing any pool with a burn path produced a violation that
    # was not a bug. (#2317)
    burnable = AMM.replace(
        "contract Pair {",
        "contract Pair {\n    function burn(address to) external returns (uint256) {}\n"
        "    function totalSupply() public view returns (uint256) {}\n")
    ids = _ids(burnable)
    assert "amm_constant_product" not in ids
    assert "amm_reserves_back_supply" in ids
    # a pool with no burn path keeps the (sound) constant-product bound
    assert "amm_constant_product" in _ids(AMM)


def test_router_bound_is_withheld_when_it_cannot_be_falsified():
    # `address(target).balance == 0` is a permanent `0 == 0` for a router that
    # cannot receive ETH, yet it was reported in `machineChecked` — an
    # unfalsifiable MEV-family invariant counted as asserted. (#2316)
    assert "router_no_leftover_native" not in _ids(ROUTER_NON_PAYABLE)
    assert "router_no_leftover_native" in _ids(ROUTER)


# ── classifier must not fire on import paths / non-token bases ──────────────

_SAFEERC20_USER = '''\
// SPDX-License-Identifier: MIT
pragma solidity 0.8.28;

import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ERC721Holder} from "@openzeppelin/contracts/token/ERC721/utils/ERC721Holder.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract Caliber is ReentrancyGuard, ERC721Holder {
    function managePosition(uint256 id) external {}
}
'''


def _inv_ids(source: str) -> list[str]:
    return [i.id for i in library_invariants(source)]


class TestClassifierDoesNotFireOnImportPaths:
    """An import PATH is a string literal; a path segment is word-bounded by its
    slashes, so `\\bERC20\\b` matched `token/ERC20/utils/SafeERC20.sol` and a
    contract that merely uses SafeERC20 was classified as an ERC-20 itself. The
    emitted `target.balanceOf(...)` then failed to compile, taking the whole
    generated suite with it."""

    def test_safeerc20_user_is_not_an_erc20(self):
        assert "erc20_balance_within_supply" not in _inv_ids(_SAFEERC20_USER)

    def test_erc20_in_a_comment_is_not_an_erc20(self):
        src = ("pragma solidity 0.8.0;\n"
               "// this vault wraps an ERC20 asset\n"
               "contract V is ReentrancyGuard { function f() external {} }\n")
        assert "erc20_balance_within_supply" not in _inv_ids(src)

    def test_holder_bases_alone_do_not_excuse_the_getter_check(self):
        src = ("pragma solidity 0.8.0;\n"
               "contract H is ERC721Holder, ERC1155Holder { function f() external {} }\n")
        assert _inv_ids(src) == []


class TestLegitimateTokenClassificationStillWorks:
    """The loose classifier is load-bearing — these must keep emitting."""

    def test_erc4626_base_in_another_file(self):
        src = "pragma solidity 0.8.0;\ncontract MyVault is ERC4626 { function f() external {} }\n"
        out = _inv_ids(src)
        assert "erc4626_share_solvency" in out
        assert "erc20_balance_within_supply" in out

    def test_erc20_base_in_another_file(self):
        src = "pragma solidity 0.8.0;\ncontract Tok is ERC20 { function f() external {} }\n"
        assert "erc20_balance_within_supply" in _inv_ids(src)

    def test_real_getters_with_no_base(self):
        src = ("pragma solidity 0.8.0;\ncontract Tok {\n"
               "  function balanceOf(address) external view returns (uint256) {}\n"
               "  function totalSupply() external view returns (uint256) {}\n}\n")
        assert "erc20_balance_within_supply" in _inv_ids(src)


# ── strategy-executor / position-accounting family (#3268) ─────────────────

_POSITION_MANAGER = '''\
pragma solidity 0.8.28;
contract Caliber {
    function getPositionsLength() external view returns (uint256) {}
    function getPositionId(uint256) external view returns (uint256) {}
    function getPosition(uint256) external view returns (uint256) {}
    function isBaseToken(address) external view returns (bool) {}
    function accountingToken() external view returns (address) {}
    function getBaseTokensLength() external view returns (uint256) {}
    function getBaseToken(uint256) external view returns (address) {}
}
'''


class TestPositionManagerFamily:
    """Before this family existed a strategy-executor matched NO template, so
    every derived property fell through to a `revert("not implemented")` stub
    and the generated suite asserted nothing at all."""

    def test_emits_real_assertions(self):
        ids = _inv_ids(_POSITION_MANAGER)
        assert "posmgr_accounting_token_is_base" in ids
        assert "posmgr_position_ids_nonzero" in ids
        assert "posmgr_base_tokens_nonzero_addr" in ids

    def test_expressions_are_guarded_against_empty_registry(self):
        """An out-of-bounds index would revert, and a reverting invariant is
        indistinguishable from a broken one to the fuzzer."""
        by_id = {i.id: i.expression for i in library_invariants(_POSITION_MANAGER)}
        assert by_id["posmgr_position_ids_nonzero"].startswith(
            "target.getPositionsLength() == 0 ||")
        # Guarded for the pre-initialization state too: the generated harness
        # deploys an uninitialized target, where accountingToken() is address(0).
        # An invariant that fails for a non-bug reason is worse than none.
        assert by_id["posmgr_accounting_token_is_base"].startswith(
            "target.accountingToken() == address(0) ||")
        assert by_id["posmgr_base_tokens_nonzero_addr"].startswith(
            "target.getBaseTokensLength() == 0 ||")

    def test_requires_the_full_registry_triple(self):
        """A contract that merely exposes `getPosition` is not swept in."""
        one = ("pragma solidity 0.8.0;\ncontract P {\n"
               "  function getPosition(uint256) external view returns (uint256) {}\n}\n")
        assert _inv_ids(one) == []

    def test_optional_templates_are_gated_on_their_getters(self):
        """Without isBaseToken/accountingToken the token template is omitted, so
        the emitted expression never references a getter the target lacks."""
        minimal = ("pragma solidity 0.8.0;\ncontract C {\n"
                   "  function getPositionsLength() external view returns (uint256) {}\n"
                   "  function getPositionId(uint256) external view returns (uint256) {}\n"
                   "  function getPosition(uint256) external view returns (uint256) {}\n}\n")
        ids = _inv_ids(minimal)
        assert ids == ["posmgr_position_ids_nonzero"]

    def test_plain_token_does_not_get_position_invariants(self):
        tok = ("pragma solidity 0.8.0;\ncontract T {\n"
               "  function balanceOf(address) external view returns (uint256) {}\n"
               "  function totalSupply() external view returns (uint256) {}\n}\n")
        assert not any(i.startswith("posmgr_") for i in _inv_ids(tok))
