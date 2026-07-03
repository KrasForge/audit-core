"""Tests for ink! message selector derivation (#95)."""

from __future__ import annotations

import pytest

from audit_core.ink.keys import blake2b_256, ink_selector


class TestSelector:
    @pytest.mark.parametrize("name,expected", [
        # Canonical ink! flipper selectors from cargo-contract metadata.
        ("flip", "0x633aa551"),
        ("get", "0x2f865bd9"),
    ])
    def test_known_vectors(self, name, expected):
        assert ink_selector(name) == expected

    def test_hex_prefixed_4_bytes(self):
        sel = ink_selector("transfer")
        assert sel.startswith("0x")
        assert len(sel) == 10  # 0x + 8 hex chars

    def test_trait_namespacing_differs(self):
        assert ink_selector("get") != ink_selector("get", trait="Erc20")

    def test_blake2b_256_length(self):
        assert len(blake2b_256(b"x")) == 32
