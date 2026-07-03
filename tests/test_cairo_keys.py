"""Tests for Starknet entry-point selector derivation (#77)."""

from __future__ import annotations

import pytest

from audit_core.cairo.keys import _MASK_250, entry_point_selector, starknet_keccak


class TestStarknetKeccak:
    def test_is_250_bit_bounded(self):
        for name in (b"transfer", b"__validate__", b"a_very_long_function_name"):
            assert 0 <= starknet_keccak(name) <= _MASK_250

    def test_deterministic(self):
        assert starknet_keccak(b"foo") == starknet_keccak(b"foo")


class TestEntryPointSelector:
    @pytest.mark.parametrize("name,expected", [
        # Canonical Starknet selectors (get_selector_from_name).
        ("transfer", "0x83afd3f4caedc6eebf44246fe54e38c95e3179a5ec9ea81740eca5b482d12e"),
        ("__validate__", "0x162da33a4585851fe8d3af3c2a9c60b557814e221e0d4f30ff0b2189d9c7775"),
        ("__execute__", "0x15d40a3d6ca2ac30f4031e42be28da9b056fef9bb7357ac5e85627ee876e5ad"),
    ])
    def test_known_vectors(self, name, expected):
        assert entry_point_selector(name) == expected

    def test_hex_prefixed(self):
        assert entry_point_selector("balanceOf").startswith("0x")
