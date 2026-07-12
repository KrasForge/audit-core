"""Golden fixtures for the storage-safety detectors (#444)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.storage_scan import find_storage_issues

DELETE_MAPPING = """
contract C {
    mapping(address => uint256) public balances;
    function wipe() external {
        delete balances;
    }
}
"""

DELETE_KEY = """
contract C {
    mapping(address => uint256) public balances;
    function clear(address a) external {
        delete balances[a];
    }
}
"""

UNINIT_POINTER = """
contract C {
    struct Item { uint256 x; }
    Item[] items;
    function bad(uint256 i) external {
        Item storage it;
        it.x = i;
    }
}
"""

INIT_POINTER = """
contract C {
    struct Item { uint256 x; }
    Item[] items;
    function ok(uint256 i) external {
        Item storage it = items[i];
        it.x = 1;
    }
}
"""


# The `delete balances;` trigger appears only inside a block comment.
COMMENT_ONLY = """
contract C {
    mapping(address => uint256) public balances;
    /* a documented example:
       function wipe() external { delete balances; }
    */
    function ok() external pure {}
}
"""

# The whole-mapping delete appears only inside a string literal.
STRING_ONLY = """
contract C {
    mapping(address => uint256) public balances;
    function note() external pure returns (string memory) {
        return "delete balances;";
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_storage_issues([("S.sol", src)])}


def test_delete_whole_mapping_flagged():
    assert "delete-mapping-noop" in _shapes(DELETE_MAPPING)


def test_delete_key_quiet():
    assert "delete-mapping-noop" not in _shapes(DELETE_KEY)


def test_uninitialized_pointer_flagged():
    assert "uninitialized-storage-pointer" in _shapes(UNINIT_POINTER)


def test_initialized_pointer_quiet():
    assert "uninitialized-storage-pointer" not in _shapes(INIT_POINTER)


def test_block_comment_only_quiet():
    assert _shapes(COMMENT_ONLY) == set()


def test_string_literal_only_quiet():
    assert _shapes(STRING_ONLY) == set()
