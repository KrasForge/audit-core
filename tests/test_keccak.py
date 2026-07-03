"""Tests for the pure-Python Keccak-256 implementation."""

from __future__ import annotations

import pytest

from audit_core.keccak import function_selector, keccak256


class TestKeccak256:
    def test_empty(self):
        assert (
            keccak256(b"").hex()
            == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        )

    def test_abc(self):
        assert (
            keccak256(b"abc").hex()
            == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        )

    def test_digest_length(self):
        assert len(keccak256(b"anything")) == 32

    def test_differs_from_nist_sha3(self):
        # The whole reason this module exists: Keccak-256 != NIST SHA3-256.
        import hashlib
        assert keccak256(b"") != hashlib.sha3_256(b"").digest()

    def test_long_input_spanning_multiple_blocks(self):
        # 200 bytes > 136-byte rate, so this exercises multiple absorb blocks.
        assert (
            keccak256(b"a" * 200).hex()
            == "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d"
        )

    def test_deterministic(self):
        assert keccak256(b"x" * 500) == keccak256(b"x" * 500)


class TestFunctionSelector:
    @pytest.mark.parametrize("sig,expected", [
        ("transfer(address,uint256)", "a9059cbb"),
        ("approve(address,uint256)", "095ea7b3"),
        ("balanceOf(address)", "70a08231"),
        ("totalSupply()", "18160ddd"),
        ("name()", "06fdde03"),
        ("transferFrom(address,address,uint256)", "23b872dd"),
        ("owner()", "8da5cb5b"),
    ])
    def test_known_selectors(self, sig, expected):
        assert function_selector(sig) == expected

    def test_selector_is_8_hex_chars(self):
        sel = function_selector("foo(uint256)")
        assert len(sel) == 8
        assert all(c in "0123456789abcdef" for c in sel)
