"""Tests for the shared Phase-3 fact-extraction layer (#2015)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.p3_facts import func_bodies

_SRC = """
contract C {
    uint256 public x;

    function deposit(uint256 amount) external {
        x += amount;
    }

    function withdraw() public {
        if (x > 0) { x = 0; }
    }

    function iface() external;  // declaration only, no body

    function nested() internal {
        for (uint i; i < 3; i++) { x++; }
    }
}
"""


def test_extracts_named_bodies_with_lines() -> None:
    bodies = func_bodies(_SRC)
    names = [name for name, _body, _line in bodies]
    assert names == ["deposit", "withdraw", "nested"]  # declaration skipped


def test_body_is_brace_balanced_and_includes_signature() -> None:
    bodies = func_bodies(_SRC)
    by_name = {name: body for name, body, _ in bodies}
    dep = by_name["deposit"]
    assert dep.startswith("function deposit")
    assert dep.count("{") == dep.count("}") == 1
    # nested braces are balanced within the returned body
    nested = by_name["nested"]
    assert nested.count("{") == nested.count("}") == 2


def test_line_numbers_are_1_based() -> None:
    bodies = func_bodies(_SRC)
    lines = {name: line for name, _body, line in bodies}
    # deposit's `function` keyword is on line 5 of _SRC (leading newline = line 1).
    assert lines["deposit"] == 5


def test_empty_and_no_functions() -> None:
    assert func_bodies("") == []
    assert func_bodies("contract C { uint x; }") == []


def test_matches_migrated_detector_usage() -> None:
    # The 12 detectors that adopted the shared extractor alias it as _func_bodies;
    # confirm the alias resolves to this function (output-identical migration).
    from audit_core.phases.p3_automated_triage import aa_scan, permit_scan
    assert aa_scan._func_bodies is func_bodies
    assert permit_scan._func_bodies is func_bodies
