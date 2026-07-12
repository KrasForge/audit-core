"""Tests for the rounding-site detector core (#234)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.rounding_scan import find_rounding_sites


def _one(src: str):
    sites = find_rounding_sites(src, "V.sol")
    assert len(sites) == 1, [s.expression for s in sites]
    return sites[0]


def test_plain_division_is_floor():
    s = _one("uint x = a / b;")
    assert s.op == "div"
    assert s.direction == "floor"


def test_muldiv_defaults_to_floor():
    s = _one("uint x = Math.mulDiv(a, b, c);")
    assert s.op == "round-call"
    assert s.direction == "floor"


def test_muldivup_is_ceil():
    s = _one("uint s = a.mulDivUp(b, c);")
    assert s.direction == "ceil"


def test_muldivdown_is_floor():
    s = _one("uint s = a.mulDivDown(b, c);")
    assert s.direction == "floor"


def test_explicit_rounding_up_is_ceil():
    s = _one("uint s = FullMath.mulDiv(a, b, c, Math.Rounding.Up);")
    assert s.direction == "ceil"


def test_ceil_idiom_is_ceil():
    s = _one("uint s = (a + b - 1) / b;")
    assert s.op == "div"
    assert s.direction == "ceil"


def test_ceildiv_helper_is_ceil():
    s = _one("uint s = ceilDiv(a, b);")
    assert s.direction == "ceil"


def test_convert_is_unknown_without_hint():
    s = _one("uint s = convertToShares(assets);")
    assert s.op == "convert"
    assert s.direction == "unknown"


def test_comment_division_ignored():
    assert find_rounding_sites("// shares = a / b rounds down\nuint x = 1;") == []


def test_block_comment_division_ignored():
    # #1680: a division inside a multi-line /* */ block is not a live site.
    src = "/* example:\nuint x = a / b;\n*/\nuint y = 1;"
    assert find_rounding_sites(src) == []


def test_string_division_ignored():
    # #1680: a "/" inside a string literal is not a division site.
    assert find_rounding_sites('string s = "a / b";') == []


def test_line_numbers_reported():
    src = "contract V {\n    function f() public {\n        uint x = a / b;\n    }\n}"
    site = _one(src)
    assert site.line == 3


def test_to_dict_shape():
    d = _one("uint x = a / b;").to_dict()
    assert set(d) == {"file", "line", "op", "direction", "expression"}
