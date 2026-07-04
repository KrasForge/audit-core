"""Golden fixtures for the unicode source-safety detectors (fifth wave AC).

The dangerous characters are built with ``chr()`` from their code points, so this
test file itself stays pure ASCII while the strings carry the real characters at
runtime.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.unicode_scan import find_unicode_issues

RLO = chr(0x202E)      # RIGHT-TO-LEFT OVERRIDE (Trojan Source)
ZWSP = chr(0x200B)     # ZERO WIDTH SPACE
NB_SPACE = chr(0x00A0)  # NO-BREAK SPACE
BOM = chr(0xFEFF)      # BYTE ORDER MARK
E_ACUTE = chr(0x00E9)  # a normal accented letter

# A right-to-left override hidden in a comment: the Trojan Source PoC.
BIDI_IN_COMMENT = (
    "contract C {\n"
    "    // " + RLO + "yleno nimda\n"
    "    function admin() external {}\n"
    "}\n"
)

# A zero-width space inside an identifier.
ZERO_WIDTH_IDENT = (
    "contract C {\n"
    "    uint256 admin" + ZWSP + "ister = 1;\n"
    "}\n"
)

# A no-break space masquerading as a normal space.
NBSP = "contract C {\n    uint256 x =" + NB_SPACE + "1;\n}\n"

# A byte-order mark in the file body (not at offset 0).
BOM_IN_BODY = "contract C {\n" + BOM + "    uint256 x = 1;\n}\n"

# Clean ASCII source.
CLEAN = "contract C {\n    uint256 x = 1;\n}\n"

# Ordinary non-ASCII text in a string literal must NOT be flagged.
CLEAN_ACCENT = 'contract C {\n    string name = "caf' + E_ACUTE + '";\n}\n'

# A legitimate leading byte-order mark must NOT be flagged.
LEADING_BOM = BOM + "contract C {\n    uint256 x = 1;\n}\n"


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_unicode_issues([("C.sol", src)])}


def test_bidi_override_flagged():
    assert "bidi-control-character" in _shapes(BIDI_IN_COMMENT)


def test_zero_width_identifier_flagged():
    assert "invisible-character" in _shapes(ZERO_WIDTH_IDENT)


def test_nbsp_flagged():
    assert "invisible-character" in _shapes(NBSP)


def test_bom_in_body_flagged():
    assert "invisible-character" in _shapes(BOM_IN_BODY)


def test_clean_ascii_quiet():
    assert _shapes(CLEAN) == set()


def test_accented_string_quiet():
    # U+00E9 is a normal accented letter, not a dangerous control character.
    assert _shapes(CLEAN_ACCENT) == set()


def test_leading_bom_quiet():
    assert _shapes(LEADING_BOM) == set()


def test_line_and_column_reported():
    issues = find_unicode_issues([("C.sol", BIDI_IN_COMMENT)])
    assert len(issues) == 1
    hit = issues[0]
    assert hit.line == 2
    assert hit.column == 8  # after the 7 characters "    // "
    assert hit.codepoint == 0x202E
    assert hit.to_dict()["codepoint"] == "U+202E"
