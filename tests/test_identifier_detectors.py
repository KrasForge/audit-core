"""Golden fixtures for the identifier and name-safety detectors (seventh wave AF)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.identifier_scan import (
    find_identifier_issues,
)

SHADOW_PARAM = """
contract C {
    address public owner;
    function setOwner(address owner) external {
        owner = owner;
    }
}
"""

SHADOW_CONSTRUCTOR = """
contract C {
    uint256 public cap;
    constructor(uint256 cap) {
        cap = cap;
    }
}
"""

NO_SHADOW = """
contract C {
    address public owner;
    function setOwner(address newOwner) external {
        owner = newOwner;
    }
}
"""

# A Cyrillic small "a" (U+0430) hidden in an otherwise Latin word, built with
# chr() so this test file stays ASCII.
CYR_A = chr(0x0430)
HOMOGLYPH = (
    "contract C {\n"
    "    function f() external pure returns (string memory) {\n"
    '        return "p' + CYR_A + 'yload";\n'
    "    }\n"
    "}\n"
)

CLEAN = """
contract C {
    address public owner;
    function setOwner(address newOwner) external {
        owner = newOwner;
    }
    function role() external pure returns (string memory) {
        return "payload";
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_identifier_issues([("C.sol", src)])}


def test_parameter_shadows_state_variable():
    assert "state-variable-shadowing" in _shapes(SHADOW_PARAM)


def test_constructor_parameter_shadows():
    assert "state-variable-shadowing" in _shapes(SHADOW_CONSTRUCTOR)


def test_distinct_parameter_name_quiet():
    assert "state-variable-shadowing" not in _shapes(NO_SHADOW)


def test_mixed_script_word_flagged():
    assert "confusable-homoglyph" in _shapes(HOMOGLYPH)


def test_clean_ascii_quiet():
    assert _shapes(CLEAN) == set()


def test_shadow_reports_function_line():
    issues = find_identifier_issues([("C.sol", SHADOW_PARAM)])
    shadow = [i for i in issues if i.shape == "state-variable-shadowing"]
    assert len(shadow) == 1
    assert shadow[0].line == 4
