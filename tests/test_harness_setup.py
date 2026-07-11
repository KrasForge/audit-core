"""Tests for realistic invariant-harness setup wiring (#250)."""

from __future__ import annotations

from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
    EntryPoint,
    Invariant,
    generate_handler,
    generate_invariants,
)

ENTRY_POINTS = [
    EntryPoint("deposit", ("uint256", "address"), "nonpayable"),
    EntryPoint("withdraw", ("uint256",), "nonpayable"),
    EntryPoint("totalAssets", (), "view"),
]
INVARIANTS = [Invariant("solvency", "target.totalAssets() >= target.totalDebt()")]


def _suite() -> str:
    return generate_invariants("Vault", "src/Vault.sol", INVARIANTS, ENTRY_POINTS)


def test_actors_are_funded_and_match_handler():
    suite = _suite()
    handler = generate_handler("Vault", "src/Vault.sol", ENTRY_POINTS)
    for actor in ("0xA11CE", "0xB0B", "0xCAFE"):
        assert f"vm.deal(address({actor}), 100 ether);" in suite
        assert f"actors.push(address({actor}));" in handler


def test_target_selector_restricts_to_state_changing_handlers():
    suite = _suite()
    assert "bytes4[] memory selectors = new bytes4[](2);" in suite
    assert "selectors[0] = Handler.h_deposit.selector;" in suite
    assert "selectors[1] = Handler.h_withdraw.selector;" in suite
    # view entry points are not fuzzed
    assert "h_totalAssets.selector" not in suite
    assert "targetSelector(FuzzSelector({addr: address(handler), selectors: selectors}));" in suite


def test_fuzzselector_not_imported_as_file_export():
    # #1116: FuzzSelector is a struct nested in StdInvariant, not a file-level
    # export — importing it fails to compile. It must NOT be imported, but is
    # still usable in the wiring via the Test ⊃ StdInvariant inheritance.
    suite = _suite()
    assert 'import {FuzzSelector} from "forge-std/StdInvariant.sol";' not in suite
    assert "FuzzSelector({addr: address(handler)" in suite  # used via inheritance


def test_still_wires_target_contract():
    assert "targetContract(address(handler));" in _suite()


def test_without_entry_points_no_selector_block():
    suite = generate_invariants("Vault", "src/Vault.sol", INVARIANTS)
    assert "targetSelector(" not in suite
    assert "FuzzSelector" not in suite
    # actors are still funded
    assert "vm.deal(address(0xA11CE), 100 ether);" in suite
    assert "targetContract(address(handler));" in suite


def test_custom_deal_amount():
    suite = generate_invariants(
        "Vault", "src/Vault.sol", INVARIANTS, ENTRY_POINTS, deal_eth="5 ether")
    assert "vm.deal(address(0xA11CE), 5 ether);" in suite
