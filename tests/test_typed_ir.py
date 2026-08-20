"""Typed-IR substrate — linear + effect + refinement (#2101)."""

from __future__ import annotations

from audit_core.frontend import parse
from audit_core.logic.typed_ir import (
    Effect,
    Refinement,
    ResourceOp,
    TypedFunction,
    lower_function,
)

SRC = """
contract Vault {
    uint256 private _reserve;
    uint256 public totalSupply;

    function withdraw(uint256 a) external {
        require(a > 0);
        (bool ok,) = msg.sender.call{value: a}("");
        _reserve -= a;                 // swrite (burn) AFTER extcall
    }
    function mintShares(address to, uint256 a) external {
        totalSupply += a;              // swrite (mint)
    }
    function peek() external view returns (uint256) {
        return _reserve;               // sread
    }
}
"""


def _fn(name):
    unit = parse(SRC)
    contract = unit.contracts[0]
    state = {v.name for v in contract.state_vars}
    fn = next(f for f in contract.functions if f.name == name)
    return lower_function(fn, state)


class TestEffects:
    def test_effect_signature(self):
        tf = _fn("withdraw")
        effects = tf.effects()
        assert Effect.EXTCALL in effects
        assert Effect.SWRITE in effects
        assert Effect.REVERT in effects

    def test_read_only_function(self):
        tf = _fn("peek")
        assert tf.effects() <= {Effect.SREAD, Effect.PURE, Effect.REVERT}
        assert Effect.SWRITE not in tf.effects()

    def test_extcall_before_write_detected(self):
        assert _fn("withdraw").extcall_before_write() is True

    def test_no_extcall_no_hazard(self):
        assert _fn("mintShares").extcall_before_write() is False


class TestLinear:
    def test_mint_is_positive_delta(self):
        assert _fn("mintShares").resource_delta() == 1

    def test_burn_is_negative_delta(self):
        # withdraw does `_reserve -= a` → burn.
        assert _fn("withdraw").resource_delta() == -1


class TestRefinement:
    def test_refinement_attached(self):
        tf = TypedFunction("f", (), (Refinement("a", "a > 0"),))
        assert tf.refinements[0].predicate == "a > 0"


class TestInstr:
    def test_instrs_have_lines_and_effects(self):
        tf = _fn("withdraw")
        assert tf.instrs
        assert all(isinstance(i.effect, Effect) for i in tf.instrs)
        assert any(i.resource == ResourceOp.MOVE or i.resource == ResourceOp.BURN
                   for i in tf.instrs)


DESUGARED = """
contract Ledger {
    mapping(address => uint256) public poolAmounts;
    uint256 public totalWeights;

    function credit(address t, uint256 a) external {
        poolAmounts[t] = poolAmounts[t] + a;
    }
    function creditReversed(address t, uint256 a) external {
        poolAmounts[t] = a + poolAmounts[t];
    }
    function debit(address t, uint256 a) external {
        poolAmounts[t] = poolAmounts[t] - a;
    }
    function reassign(uint256 _totalWeights, uint256 w) external {
        totalWeights = _totalWeights + w;
    }
    function flip(address t, uint256 a) external {
        poolAmounts[t] = a - poolAmounts[t];
    }
}
"""


def _ledger(name):
    unit = parse(DESUGARED)
    contract = unit.contracts[0]
    state = {"poolAmounts", "totalWeights"}
    fn = next(f for f in contract.functions if f.name == name)
    return lower_function(fn, state)


class TestDesugaredCompoundAssignment:
    """`x = x + a` is `x += a`, and the lowering saw only the second. (#3730)

    The reported target writes every `Vault` ledger credit the long way, so the
    contract lowered to zero resource ops and the conservation law was never
    evaluated in it.
    """

    def test_self_increment_is_a_credit(self):
        assert _ledger("credit").resource_delta() == 1

    def test_addition_commutes(self):
        assert _ledger("creditReversed").resource_delta() == 1

    def test_self_decrement_is_a_debit(self):
        # Both directions land together: recognising `x = x + a` alone would
        # leave `x = x - a` invisible, and a function holding both would gain a
        # credit with no debit to clear it.
        assert _ledger("debit").resource_delta() == -1

    def test_write_of_a_different_variable_is_not_a_credit(self):
        # `totalWeights = _totalWeights + w` reads a DIFFERENT name than it
        # writes, so it is an assignment, not a self-increment.
        assert _ledger("reassign").resource_delta() == 0

    def test_subtraction_from_is_not_a_debit(self):
        # `x = a - x` does not decrement x by a; inventing a debit here would
        # clear a real credit.
        assert _ledger("flip").resource_delta() == 0
