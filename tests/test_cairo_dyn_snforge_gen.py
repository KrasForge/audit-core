"""Tests for the snforge harness generator (#90)."""

from __future__ import annotations

from audit_core.cairo.abi import parse_abi
from audit_core.cairo.dynamic.snforge import generate_harness, write_harness

ABI = [
    {
        "type": "interface",
        "name": "IVault",
        "items": [
            {
                "type": "function",
                "name": "deposit",
                "inputs": [{"name": "amount", "type": "u256"}],
                "outputs": [],
                "state_mutability": "external",
            },
            {
                "type": "function",
                "name": "balance_of",
                "inputs": [{"name": "account", "type": "ContractAddress"}],
                "outputs": [{"type": "u256"}],
                "state_mutability": "view",
            },
        ],
    },
]


def test_generates_test_file():
    harness = generate_harness(parse_abi(ABI))
    assert "test_contract.cairo" in harness


def test_fuzzer_per_external():
    src = generate_harness(parse_abi(ABI))["test_contract.cairo"]
    assert "#[fuzzer]" in src
    assert "fn fuzz_deposit(amount: u256)" in src
    # view function is not an external, so no fuzz test for it
    assert "fuzz_balance_of" not in src


def test_invariant_stub_present():
    src = generate_harness(parse_abi(ABI))["test_contract.cairo"]
    assert "invariant_state_consistent" in src


def test_write_harness(tmp_path):
    written = write_harness(parse_abi(ABI), tmp_path / "tests")
    assert [p.name for p in written] == ["test_contract.cairo"]
    assert written[0].is_file()


def test_empty_abi():
    src = generate_harness(parse_abi([]))["test_contract.cairo"]
    assert "no external functions" in src
