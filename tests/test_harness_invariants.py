"""Tests for the Invariants.t.sol generator (#249)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    Invariant,
    generate_invariants,
)

INVARIANTS = [
    Invariant("solvency", "target.totalAssets() >= target.totalDebt()",
              "protocol stays solvent"),
    Invariant("supply-conservation", "target.sumBalances() == target.totalSupply()",
              "balances sum to supply"),
    Invariant("no-free-mint", "", "shares cannot be minted for free"),
]


def _suite() -> str:
    return generate_invariants("Vault", "src/Vault.sol", INVARIANTS)


def test_setup_wires_handler_as_target():
    s = _suite()
    assert "handler = new Handler(target);" in s
    assert "targetContract(address(handler));" in s
    assert "target = new Vault();" in s


def test_invariant_with_expression_asserts():
    s = _suite()
    assert "function invariant_solvency() public view {" in s
    assert 'assertTrue(target.totalAssets() >= target.totalDebt(), "solvency");' in s


def test_id_is_sanitised_to_identifier():
    s = _suite()
    assert "function invariant_supply_conservation() public view {" in s


def test_expressionless_invariant_becomes_stub():
    s = _suite()
    assert "function invariant_no_free_mint() public view {" in s
    assert "// TODO: encode invariant: shares cannot be minted for free" in s


def test_imports_handler_and_target():
    s = _suite()
    assert 'import {Handler} from "./Handler.sol";' in s
    assert 'import {Vault} from "src/Vault.sol";' in s
    assert "contract Invariants is Test {" in s


def test_duplicate_ids_get_unique_functions():
    s = generate_invariants("C", "src/C.sol", [
        Invariant("x", "target.a() > 0"),
        Invariant("x", "target.b() > 0"),
    ])
    assert "function invariant_x()" in s
    assert "function invariant_x_2()" in s
