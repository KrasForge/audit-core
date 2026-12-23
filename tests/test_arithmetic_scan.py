"""Regression tests for the arithmetic_scan widening-cast filter (#1916).

The unsafe-downcast heuristic used to flag *any* ``uintN(ident)`` / ``intN(ident)``
with N < 256, including widening casts that cannot truncate. These tests pin the
new behaviour: a cast whose operand width is provably <= the target width is
skipped, while genuine narrowing casts (and casts with an unresolved operand
width) are still reported.
"""

from __future__ import annotations

import pytest

from audit_core.phases.p3_automated_triage.arithmetic_scan import (
    find_unsafe_downcast,
    scan_findings,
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


# -- fixed-width non-integer operands: address and enum (#2671) ---------------

def test_uint160_of_address_param_quiet():
    # An address is exactly 160 bits, so uint256(uint160(who)) -- the canonical
    # address->uint key idiom -- cannot lose a bit. Width resolution only looked
    # at integer declarations, so the address param resolved to None and every
    # such line was reported as silent truncation. (#2671)
    src = (
        "contract C {\n"
        "    function accountKey(address who) external pure returns (uint256) {\n"
        "        return uint256(uint160(who));\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_uint160_of_address_state_var_quiet():
    # Same lossless conversion off an `address` state variable. (#2671)
    src = (
        "contract C {\n"
        "    address owner;\n"
        "    address payable treasury;\n"
        "    function f() external view returns (uint256) {\n"
        "        return uint256(uint160(owner)) + uint256(uint160(treasury));\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_uint160_of_address_cast_and_globals_quiet():
    # address(this) / payable(x) yield addresses, and msg.sender / tx.origin are
    # always address-typed -- none of these can truncate at 160 bits. The operand
    # capture stops at `address` / `msg` / `tx`, so all four used to fire. (#2671)
    src = (
        "contract C {\n"
        "    function f(address to) external view returns (uint256) {\n"
        "        uint256 a = uint256(uint160(address(this)));\n"
        "        uint256 b = uint256(uint160(msg.sender));\n"
        "        uint256 c = uint256(uint160(tx.origin));\n"
        "        uint256 d = uint256(uint160(payable(to)));\n"
        "        return a + b + c + d;\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_uint8_of_enum_variable_quiet():
    # A Solidity enum is uint8-backed (at most 256 members), so uint8(status)
    # truncates nothing. The enum-typed variable resolved to None. (#2671)
    src = (
        "contract C {\n"
        "    enum Status { Idle, Active }\n"
        "    Status public status;\n"
        "    function f(Status kind) external view returns (uint8) {\n"
        "        return uint8(status) + uint8(kind);\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_uint8_of_enum_member_access_quiet():
    # `Status.Active` is a value of the enum type, also 8 bits wide. (#2671)
    src = (
        "contract C {\n"
        "    enum Status { Idle, Active }\n"
        "    function f() external pure returns (uint8) {\n"
        "        return uint8(Status.Active);\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == set()


def test_narrowing_below_address_width_still_flags():
    # The suppression is width-based, not type-based: 160 bits into a uint128 is
    # a genuine truncation and must still be reported. (#2671)
    src = (
        "contract C {\n"
        "    address owner;\n"
        "    function f() external view returns (uint128) {\n"
        "        return uint128(uint160(owner));\n"
        "    }\n"
        "}\n"
    )
    assert _shapes(src) == {"unsafe-downcast"}
    assert _count(src) == 1


def test_address_and_int_declarations_take_max_width():
    # A name declared both `address` and `uint256` stays conservative at 256, so
    # its narrowing cast is still flagged rather than suppressed by the address
    # declaration. (#2671)
    src = (
        "contract C {\n"
        "    function a(address v) external pure { uint160 x = uint160(v); }\n"
        "    function b() external pure { uint256 v = 0; uint160 y = uint160(v); }\n"
        "}\n"
    )
    assert "unsafe-downcast" in _shapes(src)


def test_mapping_address_key_is_not_a_declaration():
    # `mapping(address => uint256)` declares no address identifier, so an
    # unrelated unresolved operand must keep flagging. (#2671)
    src = (
        "contract C {\n"
        "    mapping(address => uint256) balances;\n"
        "    function f() external { uint128 x = uint128(amount); }\n"
        "}\n"
    )
    assert "unsafe-downcast" in _shapes(src)


# ── the operand shows that it fits ───────────────────────────────────────────

@pytest.mark.parametrize("code", [
    "uint64 t = uint64(block.timestamp);",
    "uint64 c = uint64(block.chainid);",
    "uint32 t = uint32(block.timestamp % 2**32);",
    "uint32 t = uint32((block.timestamp - start) % (2 ** 32));",
    "uint96 hi = uint96(data >> 160);",
    "uint8 kind = uint8(Constants.ASSET_TYPE_ERC721);",
    "uint64 e = uint64(excess.min(type(uint64).max));",
    "uint64 e = uint64(Math.min(a + b, type(uint64).max));",
    "function f(bytes memory s) { uint8 c = uint8(s[i + 1]); }",
    "function f(bytes32 h) { uint256 x; uint256 y = uint256(h); }",
    "function f(uint256 x) { require(x <= type(uint96).max, 'big'); y = uint96(x); }",
    "function f(uint256 x) { if (x > type(uint96).max) revert Big(); y = uint96(x); }",
])
def test_a_cast_that_cannot_lose_bits_is_quiet(code):
    assert _shapes(code) == set()


@pytest.mark.parametrize("code", [
    "uint32 t = uint32(block.timestamp);",
    "uint16 t = uint16(total % 2**32);",
    # The modulo covers b alone.
    "uint32 t = uint32(a + b % 2**32);",
    "uint32 t = uint32(f(a) + (b) % 2**32);",
    "uint96 hi = uint96(data >> 96);",
    "uint64 e = uint64(excess.min(type(uint128).max));",
    "uint64 e = uint64(min(a, type(uint64).max) + fee);",
    # An array of numbers, not bytes.
    "function f(uint256[] memory s) { uint8 c = uint8(s[i]); }",
    "function f(uint256 x) { require(y <= type(uint96).max); z = uint96(x); }",
    "function f(uint256 x) { require(x <= type(uint128).max); z = uint96(x); }",
    # Checked in another function.
    "function g(uint256 x) { require(x <= type(uint96).max); }"
    " function f(uint256 x) { z = uint96(x); }",
])
def test_a_cast_that_only_looks_bounded_is_flagged(code):
    assert _shapes(code) == {"unsafe-downcast"}


def test_a_cast_over_several_lines_is_read_whole():
    assert _shapes("uint32 t = uint32(block.timestamp\n    % 2**32);") == set()
    assert _shapes("uint32 t = uint32(total\n    + 1);") == {"unsafe-downcast"}


# ── one finding per contract ─────────────────────────────────────────────────

def test_one_finding_per_contract_names_the_other_lines():
    src = (
        "contract A {\n  function f(uint256 x) external { a = uint96(x); }\n"
        "  function g(uint256 x) external { b = uint96(x); }\n}\n"
        "contract B {\n  function f(uint256 x) external { c = uint96(x); }\n}\n")
    a, b = scan_findings([("A.sol", src)])
    assert (a.line, a.otherLines) == (2, [3])
    assert a.description.endswith("Same in this contract: line 3")
    assert (b.line, b.otherLines) == (6, [])
