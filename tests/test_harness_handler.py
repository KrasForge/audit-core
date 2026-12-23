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


def test_handler_fuzzes_address_param_over_actor_set():
    h = _handler()
    # deposit(uint256, address): the address arg is drawn from the actor set via
    # its own fuzzed seed, not pinned to the pranked caller, so cross-actor
    # states (A -> B) are reachable. The call is wrapped in try/catch so a
    # precondition revert isn't a spurious invariant violation under
    # fail_on_revert=true. (#1144, #1143)
    assert "uint256 p1Seed" in h
    # the deposit is a value-flow entry point, so it also bumps its ghost
    # accumulator inside the success block. (#1142)
    assert (
        "try target.deposit(p0, actors[p1Seed % actors.length]) "
        "{ ghost_sumDeposits += p0; } catch { ghost_reverted[msg.sig]++; }" in h
    )
    # no longer pinned to the pranked caller
    assert "target.deposit(p0, actor)" not in h


def test_handler_wraps_calls_in_try_catch():
    # No bare `target.<fn>(...)` statement should be emitted — every call is
    # guarded so precondition reverts don't fail the invariant run. (#1143)
    h = _handler()
    assert "try target.deposit(" in h
    # not the bare (non-try) form
    assert "target.deposit(p0, actors[p1Seed % actors.length]);" not in h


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
    # bytes32 / string / dynamic-array params have no fuzzed representation and
    # keep their safe inline defaults; the leading bool is now a fuzzed input
    # (p0), not pinned to `true`. (#1144)
    assert 'try target.f(p0, bytes32(0), "", new address[](0)) {} catch { ghost_reverted[msg.sig]++; }' in h
    assert "bool p0" in h


# ── source → ABI-shaped surface, for the standalone 5B.1 scaffold (#3717) ──


_SRC = """// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IOracle { function peek() external view returns (uint256); }

contract Vault {
    enum Mode { Idle, Live }
    type Wad is uint256;
    struct Order { uint256 price; }

    function deposit(uint256 assets, address receiver) external returns (uint256) {}
    function setOracle(IOracle o) external {}
    function setMode(Mode m) external {}
    function pay(address payable to) external payable {}
    function submit(Order calldata o) external {}
    function scale(Wad w) external {}
    function preview(uint256 a) external view returns (uint256) {}
    function _internal(uint256 a) internal {}
}
"""


def _surface():
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        abi_entries_from_source,
    )

    return abi_entries_from_source(_SRC)


def test_source_surface_reads_the_concrete_contract():
    assert _surface().contract == "Vault"


def test_source_surface_carries_parameter_names_and_mutability():
    # The name is what tells a scaffold that a uint256 is an amount to cap at
    # the actor's balance rather than an id to fuzz freely. (#3717)
    entries = {e["name"]: e for e in _surface().entries}
    assert [i["name"] for i in entries["deposit"]["inputs"]] == ["assets", "receiver"]
    assert entries["pay"]["stateMutability"] == "payable"
    assert "preview" not in entries and "_internal" not in entries


def test_abi_encodable_types_are_mapped_not_dropped():
    entries = {e["name"]: e for e in _surface().entries}
    # A contract parameter is ABI-encoded as an address and an enum as a uint8,
    # so declaring them that way calls the real function correctly.
    assert entries["setOracle"]["inputs"][0]["type"] == "address"
    assert entries["setMode"]["inputs"][0]["type"] == "uint8"
    assert entries["pay"]["inputs"][0]["type"] == "address"


def test_untypeable_parameters_are_reported_with_a_reason():
    surface = _surface()
    blocked = {u["signature"].split("(")[0]: u["reason"] for u in surface.unreachable}
    assert "submit" in blocked and "scale" in blocked
    assert "does not compile" in blocked["submit"]
    assert {e["name"] for e in surface.entries}.isdisjoint({"submit", "scale"})
