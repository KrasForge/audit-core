"""Tests for Anchor discriminator derivation."""

from __future__ import annotations

import hashlib

import pytest

from audit_core.solana.keys import (
    account_discriminator,
    discriminator,
    instruction_discriminator,
)


class TestDiscriminator:
    def test_matches_sha256_prefix(self):
        assert discriminator("global", "initialize") == (
            hashlib.sha256(b"global:initialize").digest()[:8]
        )

    def test_length_is_8_bytes(self):
        assert len(discriminator("global", "foo")) == 8


class TestInstructionDiscriminator:
    @pytest.mark.parametrize("name,expected", [
        # Known Anchor instruction discriminators.
        ("initialize", "afaf6d1f0d989bed"),
        ("deposit", "f223c68952e1f2b6"),
        ("withdraw", "b712469c946da122"),
    ])
    def test_known_vectors(self, name, expected):
        assert instruction_discriminator(name) == expected

    def test_is_16_hex_chars(self):
        d = instruction_discriminator("some_handler")
        assert len(d) == 16
        assert all(c in "0123456789abcdef" for c in d)


class TestAccountDiscriminator:
    def test_account_namespace(self):
        assert account_discriminator("Vault") == (
            hashlib.sha256(b"account:Vault").digest()[:8].hex()
        )

    def test_differs_from_instruction(self):
        # Same name, different namespace, must differ.
        assert account_discriminator("Vault") != instruction_discriminator("Vault")
