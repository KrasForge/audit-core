"""Tests for the Trident harness generator (#54)."""

from __future__ import annotations

from audit_core.solana.dynamic.trident import generate_harness, write_harness
from audit_core.solana.idl import parse_idl

IDL = {
    "metadata": {"name": "vault", "version": "0.1.0"},
    "instructions": [
        {
            "name": "initialize",
            "accounts": [{"name": "vault"}, {"name": "authority"}],
            "args": [{"name": "bump", "type": "u8"}],
        },
        {
            "name": "withdraw",
            "accounts": [{"name": "vault"}, {"name": "recipient"}],
            "args": [{"name": "amount", "type": "u64"}],
        },
    ],
    "accounts": [],
    "types": [],
}


def test_generates_two_files():
    idl = parse_idl(IDL)
    files = generate_harness(idl)
    assert set(files) == {"fuzz_instructions.rs", "test_fuzz.rs"}


def test_enum_has_variant_per_instruction():
    idl = parse_idl(IDL)
    fuzz = generate_harness(idl)["fuzz_instructions.rs"]
    assert "Initialize(Initialize)" in fuzz
    assert "Withdraw(Withdraw)" in fuzz
    # accounts and data seeded from the IDL
    assert "pub vault: AccountId," in fuzz
    assert "pub amount: u64," in fuzz
    assert "pub bump: u8," in fuzz


def test_entrypoint_has_invariant_hook():
    idl = parse_idl(IDL)
    test = generate_harness(idl)["test_fuzz.rs"]
    assert "fuzz_trident!" in test
    assert "invariant" in test.lower()


def test_write_harness(tmp_path):
    idl = parse_idl(IDL)
    written = write_harness(idl, tmp_path / "trident-tests")
    assert {p.name for p in written} == {"fuzz_instructions.rs", "test_fuzz.rs"}
    for p in written:
        assert p.is_file()


def test_empty_idl_still_generates():
    idl = parse_idl({"instructions": []})
    files = generate_harness(idl)
    assert "no instructions" in files["fuzz_instructions.rs"]
