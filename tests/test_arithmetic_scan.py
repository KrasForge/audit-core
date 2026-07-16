"""Regression tests for the arithmetic_scan widening-cast filter (#1916).

The unsafe-downcast heuristic used to flag *any* ``uintN(ident)`` / ``intN(ident)``
with N < 256, including widening casts that cannot truncate. These tests pin the
new behaviour: a cast whose operand width is provably <= the target width is
skipped, while genuine narrowing casts (and casts with an unresolved operand
width) are still reported.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.arithmetic_scan import (
    find_unsafe_downcast,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_unsafe_downcast([("A.sol", src)])}


def _count(src: str) -> int:
    return len(find_unsafe_downcast([("A.sol", src)]))


# -- widening casts are no longer false positives ----------------------------

def test_widening_cast_from_declared_narrower_var_quiet():
    # uint64 -> uint128 widens; the high bits cannot be lost.
    src = (
        "contract C {\n"
        "    uint64 small;\n"
        "    function f() external {\n"
        "        uint128 big = uint128(small);\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_named_uint64var_operand_quiet():
    # The issue's literal example: a variable *named* uint64Var declared uint64.
    src = (
        "contract C {\n"
        "    uint64 uint64Var;\n"
        "    function f() external {\n"
        "        uint128 y = uint128(uint64Var);\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_nested_widening_cast_quiet():
    # uint128(uint64(v)) re-widens: the outer cast is not a downcast, and with v
    # declared uint64 the inner uint64(v) is same-width -- so the line stays quiet.
    src = (
        "contract C {\n"
        "    uint64 v;\n"
        "    function f() external { uint128 x = uint128(uint64(v)); }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_nested_inner_downcast_of_wide_var_flags():
    # Regression: in uint128(uint64(big)) the *inner* uint64 cast truncates a
    # uint256 down to 64 bits. The whole-token operand capture consumed `uint64`,
    # so finditer skipped past the inner cast and it went unreported (0 findings);
    # the non-consuming lookahead re-scans it. The outer uint128 cast stays
    # suppressed as re-widening -> exactly one finding (the inner), not two.
    src = (
        "contract C {\n"
        "    uint256 big;\n"
        "    function f() external { uint128 y = uint128(uint64(big)); }\n"
        "}\n"
    )
    assert _shapes(src) == {"unsafe-downcast"}
    assert _count(src) == 1


def test_nested_inner_downcast_signed_variant_flags():
    # Same defect for the signed int128(int64(big)) form.
    src = (
        "contract C {\n"
        "    int256 big;\n"
        "    function f() external { int128 y = int128(int64(big)); }\n"
        "}\n"
    )
    assert _shapes(src) == {"unsafe-downcast"}
    assert _count(src) == 1


def test_nested_inner_cast_unresolved_operand_flags():
    # Policy consistency (cf. test_unresolved_operand_still_flags): an inner cast
    # whose operand width is unresolved is reported just like a top-level one, now
    # that the inner cast is actually visited. Previously the consumed `uint64`
    # token hid this narrowing cast entirely.
    assert "unsafe-downcast" in _shapes("uint128 x = uint128(uint64(v));")


def test_same_width_declared_operand_quiet():
    # uint128(a) where a is uint128 loses nothing.
    src = (
        "contract C {\n"
        "    uint128 a;\n"
        "    function f() external { uint128 b = uint128(a); }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_param_widening_cast_quiet():
    # Function parameters count as declarations too.
    src = (
        "contract C {\n"
        "    function f(uint32 amt) external {\n"
        "        uint64 wide = uint64(amt);\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


# -- genuine downcasts (and unresolved operands) still flag -------------------

def test_genuine_downcast_from_declared_wider_var_flags():
    # uint256 -> uint128 truncates: must still be reported.
    src = (
        "contract C {\n"
        "    uint256 total;\n"
        "    function f() external {\n"
        "        uint128 packed = uint128(total);\n"
        "    }\n"
        "}\n"
    )
    assert "unsafe-downcast" in _shapes(src)


def test_unresolved_operand_still_flags():
    # No declaration in scope: the heuristic keeps reporting the narrowing cast.
    assert "unsafe-downcast" in _shapes(
        "contract C { function f() external { uint128 x = uint128(amount); } }")


def test_call_operand_still_flags():
    # A function-call operand has no resolvable int width -> still flagged.
    src = (
        "contract C {\n"
        "    function f() external { uint128 x = uint128(getAmount()); }\n"
        "}\n"
    )
    assert "unsafe-downcast" in _shapes(src)


def test_nested_renarrowing_cast_still_flags():
    # uint64(uint128(v)): the outer cast narrows 128 -> 64 and must be reported.
    assert "unsafe-downcast" in _shapes("uint64 x = uint64(uint128(v));")


def test_shadowed_var_max_width_stays_conservative():
    # The same name declared both narrow and wide -> take the max width, so a
    # potential truncation is still flagged rather than silently dropped.
    src = (
        "contract C {\n"
        "    function narrow() external { uint64 v = 0; uint128 a = uint128(v); }\n"
        "    function wide() external { uint256 v = 0; uint128 b = uint128(v); }\n"
        "}\n"
    )
    assert "unsafe-downcast" in _shapes(src)


# -- pre-existing behaviour preserved ----------------------------------------

def test_literal_operand_still_quiet():
    assert _shapes("uint8 y = uint8(1);") == set()


def test_uint256_cast_still_quiet():
    assert _shapes("uint256 x = uint256(amount);") == set()


def test_comment_operand_still_quiet():
    assert _shapes("// uint128(amount) note\nuint256 x = 1;") == set()


def test_widening_does_not_suppress_a_separate_downcast_on_same_line():
    # Widening filter must be per-cast: a real downcast elsewhere still counts.
    src = (
        "contract C {\n"
        "    uint64 small;\n"
        "    uint256 total;\n"
        "    function f() external {\n"
        "        uint128 a = uint128(small); uint128 b = uint128(total);\n"
        "    }\n"
        "}\n"
    )
    assert _count(src) == 1
