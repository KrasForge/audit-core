"""Tests for the Anchor IDL parser."""

from __future__ import annotations

from audit_core.solana.idl import parse_idl
from audit_core.solana.keys import account_discriminator, instruction_discriminator

# A small IDL exercising both account-metadata conventions, args, state
# accounts (inline and via the shared types table), and an enum type.
LEGACY_IDL = {
    "version": "0.1.0",
    "name": "vault",
    "instructions": [
        {
            "name": "initialize",
            "accounts": [
                {"name": "vault", "isMut": True, "isSigner": False},
                {"name": "authority", "isMut": True, "isSigner": True},
                {"name": "systemProgram", "isMut": False, "isSigner": False},
            ],
            "args": [{"name": "bump", "type": "u8"}],
        },
        {
            "name": "deposit",
            "accounts": [
                {"name": "vault", "isMut": True, "isSigner": False},
                {"name": "depositor", "isMut": True, "isSigner": True},
            ],
            "args": [{"name": "amount", "type": "u64"}],
        },
    ],
    "accounts": [
        {
            "name": "Vault",
            "type": {
                "kind": "struct",
                "fields": [
                    {"name": "authority", "type": "publicKey"},
                    {"name": "balance", "type": "u64"},
                ],
            },
        }
    ],
    "types": [
        {
            "name": "Role",
            "type": {"kind": "enum", "variants": [{"name": "Admin"}, {"name": "User"}]},
        }
    ],
    "metadata": {"address": "Vau1t1111111111111111111111111111111111111"},
}

MODERN_IDL = {
    "address": "Prog1111111111111111111111111111111111111111",
    "metadata": {"name": "modern", "version": "0.30.1"},
    "instructions": [
        {
            "name": "withdraw",
            "discriminator": [183, 18, 70, 156, 148, 109, 161, 34],
            "accounts": [
                {"name": "vault", "writable": True, "signer": False, "pda": {"seeds": []}},
                {"name": "owner", "writable": False, "signer": True},
                {"name": "recipient", "writable": True, "signer": False, "optional": True},
            ],
            "args": [{"name": "amount", "type": "u64"}],
        }
    ],
    "accounts": [{"name": "Vault", "discriminator": [211, 8, 232, 43, 2, 66, 60, 108]}],
    "types": [
        {
            "name": "Vault",
            "type": {
                "kind": "struct",
                "fields": [{"name": "owner", "type": "pubkey"}, {"name": "amount", "type": "u64"}],
            },
        }
    ],
}


class TestParseLegacy:
    def test_program_metadata(self):
        idl = parse_idl(LEGACY_IDL)
        assert idl.name == "vault"
        assert idl.version == "0.1.0"
        assert idl.program_id == "Vau1t1111111111111111111111111111111111111"

    def test_instructions_count_and_names(self):
        idl = parse_idl(LEGACY_IDL)
        assert [ix.name for ix in idl.instructions] == ["initialize", "deposit"]

    def test_instruction_discriminator_derived(self):
        idl = parse_idl(LEGACY_IDL)
        initialize = idl.instructions[0]
        assert initialize.discriminator == instruction_discriminator("initialize")

    def test_account_meta_normalized(self):
        idl = parse_idl(LEGACY_IDL)
        authority = idl.instructions[0].accounts[1]
        assert authority.name == "authority"
        assert authority.writable is True
        assert authority.signer is True

    def test_args_parsed(self):
        idl = parse_idl(LEGACY_IDL)
        assert idl.instructions[1].args[0].name == "amount"
        assert idl.instructions[1].args[0].type == "u64"

    def test_state_account_fields(self):
        idl = parse_idl(LEGACY_IDL)
        vault = idl.accounts[0]
        assert vault.name == "Vault"
        assert vault.discriminator == account_discriminator("Vault")
        assert [f.name for f in vault.fields] == ["authority", "balance"]

    def test_enum_type_variants(self):
        idl = parse_idl(LEGACY_IDL)
        role = idl.types[0]
        assert role.kind == "enum"
        assert [f.name for f in role.fields] == ["Admin", "User"]


class TestParseModern:
    def test_program_id_from_top_level(self):
        idl = parse_idl(MODERN_IDL)
        assert idl.program_id == "Prog1111111111111111111111111111111111111111"
        assert idl.name == "modern"
        assert idl.version == "0.30.1"

    def test_writable_signer_convention(self):
        idl = parse_idl(MODERN_IDL)
        accounts = {a.name: a for a in idl.instructions[0].accounts}
        assert accounts["vault"].writable is True
        assert accounts["owner"].signer is True

    def test_optional_and_pda_flags(self):
        idl = parse_idl(MODERN_IDL)
        accounts = {a.name: a for a in idl.instructions[0].accounts}
        assert accounts["recipient"].optional is True
        assert accounts["vault"].pda is True

    def test_explicit_discriminator_used(self):
        idl = parse_idl(MODERN_IDL)
        assert idl.instructions[0].discriminator == "b712469c946da122"

    def test_account_fields_from_shared_types(self):
        idl = parse_idl(MODERN_IDL)
        vault = idl.accounts[0]
        # discriminator supplied explicitly as a byte list
        assert vault.discriminator == "d308e82b02423c6c"
        assert [f.name for f in vault.fields] == ["owner", "amount"]


class TestEmpty:
    def test_empty_idl_yields_empty_model(self):
        idl = parse_idl({})
        assert idl.instructions == []
        assert idl.accounts == []
        assert idl.types == []
        assert idl.program_id is None
