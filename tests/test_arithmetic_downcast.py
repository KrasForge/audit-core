"""Tests for the unsafe-downcast detector (#322)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.arithmetic_scan import (
    find_unsafe_downcast,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_unsafe_downcast([("A.sol", src)])}


def test_raw_downcast_flags():
    assert "unsafe-downcast" in _shapes("uint128 x = uint128(amount);")


def test_int_downcast_flags():
    assert "unsafe-downcast" in _shapes("int64 y = int64(delta);")


def test_safecast_method_is_quiet():
    assert _shapes("uint128 x = amount.toUint128();") == set()


def test_safecast_library_is_quiet():
    assert _shapes("uint128 x = SafeCast.toUint128(amount);") == set()


def test_uint256_cast_is_not_downcast():
    assert _shapes("uint256 x = uint256(amount);") == set()


def test_literal_cast_is_quiet():
    # uint8(1) truncates nothing and is not a variable narrowing
    assert _shapes("uint8 y = uint8(1);") == set()


def test_comment_ignored():
    assert _shapes("// uint128(amount) note\nuint256 x = 1;") == set()


def test_block_comment_ignored():
    # #1680: a multi-line /* */ example must not be flagged.
    assert _shapes("/* example:\nuint128 x = uint128(amount);\n*/\nuint z = 1;") == set()


def test_string_literal_ignored():
    # #1680: code-like text inside a string is not live code.
    assert _shapes('string s = "uint128(amount)";') == set()


def test_reports_width_in_rationale():
    issue = find_unsafe_downcast([("A.sol", "uint96 x = uint96(v);")])[0]
    assert "uint96" in issue.rationale
    assert issue.line == 1


def test_to_dict_shape():
    d = find_unsafe_downcast([("A.sol", "uint128 x = uint128(v);")])[0].to_dict()
    assert set(d) == {"shape", "file", "line", "snippet", "rationale"}
