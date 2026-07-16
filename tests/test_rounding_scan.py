"""Regression tests for the rounding_scan precision-shape fixes (#1867).

Three defects are pinned here:

* ``div-before-mul`` used to fire on the ``x / 10 ** 18`` scale idiom because the
  regex matched the first ``*`` of the ``**`` exponent operator. ``**`` binds
  tighter than ``/``, so that is a single division by a constant scale, not a
  divide-before-multiply. The detector now excludes the exponent operator.
* ``unchecked-sub-after-div`` used to fire when an ``unchecked`` block held *any*
  division and *any* subtraction, even in unrelated statements. It now requires a
  single statement to mix the two.
* A cosmetic hoist of ``source_text.splitlines()`` out of the round-trip loop;
  behaviour must be unchanged, so the round-trip shape is re-pinned.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.rounding_scan import (
    find_precision_shapes,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_precision_shapes(src, "V.sol")}


def _detectors(src: str) -> set[str]:
    return {f.detector for f in scan_findings([("V.sol", src)])}


# -- #1867: divide-before-multiply no longer fires on the 10**N idiom --------

def test_div_by_power_of_ten_literal_quiet():
    # `x / 10 ** 18` is a single division by a constant scale, not div-before-mul.
    assert "div-before-mul" not in _shapes("uint x = amount / 10 ** 18;")


def test_div_by_power_of_ten_decimals_quiet():
    # `amt / 10 ** decimals` is the same idiom with a variable exponent.
    assert "div-before-mul" not in _shapes("uint x = amt / 10 ** decimals;")


def test_div_by_power_of_ten_no_spaces_quiet():
    assert "div-before-mul" not in _shapes("uint x = amount / 10**18;")


def test_exponent_idiom_emits_no_divide_before_multiply_detector():
    # The high-confidence `divide-before-multiply` finding must not be produced.
    assert "divide-before-multiply" not in _detectors("uint x = amount / 10 ** 18;")


def test_genuine_div_before_mul_still_flags():
    # The real precision-loss shape must still be caught.
    assert "div-before-mul" in _shapes("uint x = a / b * c;")


def test_genuine_div_before_mul_still_high_confidence():
    # The fix removes the FP source, so the detector keeps its high confidence.
    findings = [
        f for f in scan_findings([("V.sol", "uint x = a / b * c;")])
        if f.detector == "divide-before-multiply"
    ]
    assert findings
    assert all(f.confidence == "high" for f in findings)


def test_div_before_mul_after_exponent_operand_still_flags():
    # `a / b * c` where the divisor is a plain identifier still trips: only the
    # `** exponent` case is excluded, not every multiplication.
    assert "div-before-mul" in _shapes("uint x = total / rate * price;")


# -- #1867: unchecked-sub-after-div requires a co-located div and sub --------

def test_unchecked_unrelated_div_and_sub_quiet():
    # A division in one statement and a subtraction in another, unrelated one is
    # not the "sub after div" shape.
    src = "function f() public { unchecked { x = a / b; y = c - d; } }"
    assert "unchecked-sub-after-div" not in _shapes(src)


def test_unchecked_sub_via_temp_var_quiet():
    # The division result is stored, then a separate statement subtracts an
    # unrelated pair: still not co-located, so not flagged.
    src = "function f() public { unchecked { q = a / b; r = m - n; } }"
    assert "unchecked-sub-after-div" not in _shapes(src)


def test_unchecked_related_sub_after_div_still_flags():
    # A single statement mixing division and subtraction is the genuine shape.
    src = "function f() public { unchecked { rem = balance - amount / rate; } }"
    assert "unchecked-sub-after-div" in _shapes(src)


def test_unchecked_without_division_still_quiet():
    src = "function f() public { unchecked { rem = balance - amount; } }"
    assert "unchecked-sub-after-div" not in _shapes(src)


# -- #1867 nit: hoisting splitlines() must not change round-trip detection ---

def test_round_trip_conversion_still_flags():
    src = (
        "function loop(uint assets) public returns (uint) {\n"
        "    uint s = convertToShares(assets);\n"
        "    return convertToAssets(s);\n"
        "}\n"
    )
    assert "round-trip-conversion" in _shapes(src)


def test_single_direction_conversion_still_quiet():
    src = (
        "function toShares(uint assets) public returns (uint) {\n"
        "    return convertToShares(assets);\n"
        "}\n"
    )
    assert "round-trip-conversion" not in _shapes(src)
