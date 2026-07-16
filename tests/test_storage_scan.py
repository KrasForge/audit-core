"""Regression tests for storage_scan uninitialized-storage-pointer shape (#1917).

Covers the array-typed storage-pointer false-negative fix plus the preserved
struct-typed / initialized / comment-string behaviour and the detector metadata.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.storage_scan import (
    find_storage_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_storage_issues([("S.sol", src)])}


ARRAY_UNINIT = """
contract C {
    uint256[] items;
    function bad() external {
        uint256[] storage it;
        it.push(1);
    }
}
"""

NESTED_ARRAY_UNINIT = """
contract C {
    function bad() external {
        uint256[][] storage it;
        it.length;
    }
}
"""

FIXED_ARRAY_UNINIT = """
contract C {
    struct Item { uint256 x; }
    function bad() external {
        Item[3] storage it;
        it[0].x = 1;
    }
}
"""

STRUCT_UNINIT = """
contract C {
    struct Item { uint256 x; }
    Item[] items;
    function bad(uint256 i) external {
        Item storage it;
        it.x = i;
    }
}
"""

ARRAY_INIT = """
contract C {
    uint256[] items;
    function ok() external {
        uint256[] storage it = items;
        it.push(1);
    }
}
"""

ARRAY_IN_STRING = """
contract C {
    function note() external pure returns (string memory) {
        return "uint256[] storage it;";
    }
}
"""


def test_array_typed_pointer_flagged():
    # The core false-negative fix: `uint256[] storage x;` was previously missed
    # because the base-type regex allowed only a bare identifier.
    assert "uninitialized-storage-pointer" in _shapes(ARRAY_UNINIT)


def test_nested_array_pointer_flagged():
    assert "uninitialized-storage-pointer" in _shapes(NESTED_ARRAY_UNINIT)


def test_fixed_size_array_pointer_flagged():
    assert "uninitialized-storage-pointer" in _shapes(FIXED_ARRAY_UNINIT)


def test_struct_pointer_still_flagged():
    # Broadening the regex must not regress the original struct-typed shape.
    assert "uninitialized-storage-pointer" in _shapes(STRUCT_UNINIT)


def test_initialized_array_pointer_quiet():
    assert "uninitialized-storage-pointer" not in _shapes(ARRAY_INIT)


def test_array_pointer_in_string_quiet():
    # strip_noncode must still suppress matches hidden inside string literals.
    assert _shapes(ARRAY_IN_STRING) == set()


def test_array_pointer_name_captured():
    issues = find_storage_issues([("S.sol", ARRAY_UNINIT)])
    ptr = next(i for i in issues if i.shape == "uninitialized-storage-pointer")
    assert "it" in ptr.rationale
    assert "uint256[] storage it;" == ptr.snippet


def test_array_pointer_finding_metadata():
    findings = scan_findings([("S.sol", ARRAY_UNINIT)])
    ptr = next(f for f in findings if f.detector == "uninitialized-storage-pointer")
    assert ptr.severity == "medium"
    assert ptr.confidence == "low"
    assert ptr.file == "S.sol"
