"""Tests for the invariant-harness handler generator (#248)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    generate_handler,
)

ENTRY_POINTS = [
    EntryPoint("deposit", ("uint256", "address"), "nonpayable"),
    EntryPoint("withdraw", ("uint256",), "nonpayable"),
    EntryPoint("totalAssets", (), "view"),
]


def _handler() -> str:
    return generate_handler("Vault", "src/Vault.sol", ENTRY_POINTS)


def test_handler_has_a_function_per_state_changing_entry_point():
    h = _handler()
    assert "function h_deposit(" in h
    assert "function h_withdraw(" in h
    # view functions are not driven
    assert "h_totalAssets" not in h


def test_handler_bounds_uint_inputs():
    h = _handler()
    assert "bound(p0, 0, 1e24)" in h


def test_handler_pranks_an_actor():
    h = _handler()
    assert "vm.prank(actor)" in h
    assert "actors[actorSeed % actors.length]" in h


def test_handler_fills_address_param_with_actor():
    h = _handler()
    # deposit(uint256, address): the address arg is the pranked actor. The call
    # is wrapped in try/catch so a precondition revert isn't a spurious
    # invariant violation under fail_on_revert=true. (#1143)
    assert "try target.deposit(p0, actor) {} catch {}" in h


def test_handler_wraps_calls_in_try_catch():
    # No bare `target.<fn>(...)` statement should be emitted — every call is
    # guarded so precondition reverts don't fail the invariant run. (#1143)
    h = _handler()
    assert "try target.deposit(" in h
    assert "target.deposit(p0, actor);" not in h  # not the bare form


def test_handler_imports_target_and_extends_test():
    h = _handler()
    assert 'import {Vault} from "src/Vault.sol";' in h
    assert "contract Handler is Test {" in h
    assert "Vault internal target;" in h


def test_empty_entry_points_still_valid_contract():
    h = generate_handler("C", "src/C.sol", [])
    assert "contract Handler is Test {" in h
    assert h.rstrip().endswith("}")


def test_non_fuzzable_types_get_defaults():
    h = generate_handler(
        "C", "src/C.sol",
        [EntryPoint("f", ("bool", "bytes32", "string", "address[]"), "nonpayable")],
    )
    assert 'try target.f(true, bytes32(0), "", new address[](0)) {} catch {}' in h
