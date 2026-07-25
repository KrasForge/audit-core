"""Regression tests for the identifier / name-safety detector.

Covers the homoglyph rework (fully-substituted and non-Cyrillic/Greek scripts
caught; Greek maths notation no longer flagged) and the balanced-paren parameter
walk (parameters after a function-type parameter examined for shadowing).

All non-ASCII code points are built with ``chr()`` so this file stays ASCII, the
same convention as ``tests/test_identifier_detectors.py``.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.identifier_scan import (
    find_identifier_issues,
    scan_findings,
)

# -- confusable code points, named explicitly to keep the file ASCII ---------
CYR_A = chr(0x0430)   # Cyrillic 'а' ~ Latin a
CYR_M = chr(0x043C)   # Cyrillic 'м' ~ Latin m
CYR_I = chr(0x0456)   # Cyrillic 'і' ~ Latin i
CYR_ZHE = chr(0x0436)  # Cyrillic 'ж' — NOT a Latin lookalike
GREEK_BETA = chr(0x03B2)   # 'β' — distinct Greek, not a lookalike
GREEK_SIGMA = chr(0x03C3)  # 'σ' — distinct Greek, not a lookalike
FW = {c: chr(0xFF21 + (ord(c) - ord("A"))) for c in "ADMIN"}  # fullwidth caps
FULLWIDTH_ADMIN = "".join(FW[c] for c in "ADMIN")
CHEROKEE_AB = chr(0x13AA) + chr(0x13F4)          # 'ᎪᏴ' ~ A B
ARMENIAN_ONU = chr(0x0585) + chr(0x0578) + chr(0x057D)  # 'օոս' ~ o n u


def _shapes(src: str) -> list[str]:
    return [i.shape for i in find_identifier_issues([("C.sol", src)])]


def _homoglyphs(src: str) -> list[str]:
    return [i for i in find_identifier_issues([("C.sol", src)])
            if i.shape == "confusable-homoglyph"]


# -- Medium: fully-substituted / non-mixed homoglyphs ------------------------

def test_all_cyrillic_admin_flagged():
    # 'аdміn' has zero pure-Latin *and* zero pure-Cyrillic mixing signal beyond
    # the ASCII d/n; the old mixed-script rule missed it, the table catches it.
    src = '// role: "' + CYR_A + "d" + CYR_M + CYR_I + "n" + '"\n'
    assert "confusable-homoglyph" in _shapes(src)


def test_fullwidth_latin_flagged():
    src = "// tag " + FULLWIDTH_ADMIN + "\n"
    assert "confusable-homoglyph" in _shapes(src)


def test_cherokee_flagged():
    src = "// label " + CHEROKEE_AB + "\n"
    assert "confusable-homoglyph" in _shapes(src)


def test_armenian_flagged():
    src = "// label " + ARMENIAN_ONU + "\n"
    assert "confusable-homoglyph" in _shapes(src)


def test_mixed_cyrillic_still_flagged():
    # The pre-existing behaviour: a lone Cyrillic lookalike among Latin.
    src = 'string constant ROLE = "p' + CYR_A + 'yload";\n'
    assert "confusable-homoglyph" in _shapes(src)


# -- Low: Greek maths notation / genuine foreign text is not a forgery -------

def test_greek_beta_comment_not_flagged():
    # '// βvalue' is ordinary maths notation, not a homoglyph forgery.
    src = "// " + GREEK_BETA + "value is the coupon\n"
    assert _homoglyphs(src) == []


def test_greek_sigma_not_flagged():
    src = "uint256 x; // " + GREEK_SIGMA + "x standard deviation\n"
    assert _homoglyphs(src) == []


def test_genuine_foreign_letter_not_flagged():
    # A token carrying a non-lookalike Cyrillic letter renders visibly foreign,
    # so it is not a convincing forgery of an ASCII word.
    src = "// note p" + CYR_ZHE + "yload\n"
    assert _homoglyphs(src) == []


def test_plain_ascii_quiet():
    src = (
        "contract C {\n"
        "    address public owner;\n"
        "    function setOwner(address newOwner) external { owner = newOwner; }\n"
        "}\n"
    )
    assert _shapes(src) == []


def test_homoglyph_rationale_names_codepoint():
    src = 'string constant ROLE = "' + CYR_A + 'dmin";\n'
    hits = _homoglyphs(src)
    assert len(hits) == 1
    # rationale should name the offending code point and its Latin lookalike.
    assert "U+0430" in hits[0].rationale
    assert "'a'" in hits[0].rationale


# -- Low: parameters after a function-type parameter -------------------------

FUNC_TYPE_SHADOW = (
    "contract C {\n"
    "    address public owner;\n"
    "    function exec(function(bytes memory) external returns (bool) cb,"
    " address owner) external {\n"
    "        owner = owner;\n"
    "    }\n"
    "}\n"
)


def test_param_after_function_type_param_shadow_caught():
    shadows = [i for i in find_identifier_issues([("C.sol", FUNC_TYPE_SHADOW)])
               if i.shape == "state-variable-shadowing"]
    assert len(shadows) == 1
    assert "owner" in shadows[0].snippet


def test_inner_function_type_name_not_a_false_shadow():
    # 'a' appears only inside the function-type parameter's own signature, so it
    # must not be read as the outer parameter's name.
    src = (
        "contract C {\n"
        "    uint256 public a;\n"
        "    function f(function(uint256 a) external cb) external {}\n"
        "}\n"
    )
    assert "state-variable-shadowing" not in _shapes(src)


# -- shadowing still works for the simple case + robustness ------------------

def test_simple_shadow_still_caught():
    src = (
        "contract C {\n"
        "    address public owner;\n"
        "    function setOwner(address owner) external { owner = owner; }\n"
        "}\n"
    )
    assert "state-variable-shadowing" in _shapes(src)


def test_unterminated_header_does_not_crash():
    # A parameter list that runs to EOF (partial / non-compiling input) must
    # degrade rather than raise.
    src = "contract C { function f(address owner"
    assert isinstance(find_identifier_issues([("C.sol", src)]), list)


# -- the shadowing pass reads code only, never comments / strings ------------

def test_commented_out_state_var_is_not_a_state_var():
    # A state variable that exists only in a commented-out legacy declaration
    # made every later parameter of that name read as shadowing storage, so an
    # auditor chased a storage write that no storage slot backs. (#2577)
    src = (
        "contract C {\n"
        "    // legacy, removed in v2:\n"
        "    // uint256 public fee;\n"
        "    uint256 internal rate;\n"
        "    function setRate(uint256 fee) external { rate = fee; }\n"
        "}\n"
    )
    assert _shapes(src) == []


def test_function_header_quoted_in_natspec_is_not_a_header():
    # A signature quoted in NatSpec prose ('mirrors function pay(uint256
    # amount)') was walked as a real parameter list and reported shadowing on a
    # contract whose only function takes no parameters at all. (#2577)
    src = (
        "contract C {\n"
        "    uint256 public amount;\n"
        "    /// @dev mirrors function pay(uint256 amount) on the router\n"
        "    function ping() external {}\n"
        "}\n"
    )
    assert _shapes(src) == []


def test_function_header_in_string_literal_is_not_a_header():
    # Same phantom header from a selector / signature string literal, which is
    # ordinary Solidity, not a code smell. (#2577)
    src = (
        "contract C {\n"
        "    uint256 public amount;\n"
        '    string constant SIG = "function pay(uint256 amount)";\n'
        "    function ping() external {}\n"
        "}\n"
    )
    assert _shapes(src) == []


def test_commented_out_parameter_is_not_a_parameter():
    # A parameter commented out inside the list ('/*, address owner */') split
    # on its own comma and was walked as a live parameter, so removing an
    # argument but keeping the note reported shadowing. (#2577)
    src = (
        "contract C {\n"
        "    address public owner;\n"
        "    function f(uint256 x /*, address owner */) external {}\n"
        "}\n"
    )
    assert _shapes(src) == []


def test_shadow_snippet_comes_from_the_raw_source():
    # Stripping is only an analysis view: the reported snippet must still show
    # the real source, comments included, not a run of blanks. (#2577)
    src = (
        "contract C {\n"
        "    address public owner;\n"
        "    function setOwner(address owner /* new owner */) external {\n"
        "        owner = owner;\n"
        "    }\n"
        "}\n"
    )
    shadows = [i for i in find_identifier_issues([("C.sol", src)])
               if i.shape == "state-variable-shadowing"]
    assert len(shadows) == 1
    assert "/* new owner */" in shadows[0].snippet


def test_homoglyph_still_scans_comments_and_strings():
    # Comments and string literals are the homoglyph pass's deliberate surface,
    # so stripping them for the shadowing pass must not blind it. (#2577)
    src = (
        "contract C {\n"
        "    // role " + FULLWIDTH_ADMIN + "\n"
        '    string constant ROLE = "p' + CYR_A + 'yload";\n'
        "}\n"
    )
    hits = _homoglyphs(src)
    assert [h.line for h in hits] == [2, 3]


# -- static-analysis wiring: shapes / severities preserved -------------------

def test_scan_findings_preserves_detectors_and_severity():
    src = (
        "contract C {\n"
        "    address public owner;\n"
        "    function setOwner(address owner) external { owner = owner; }\n"
        '    string constant ROLE = "' + CYR_A + 'dmin";\n'
        "}\n"
    )
    findings = scan_findings([("C.sol", src)])
    detectors = {f.detector for f in findings}
    assert detectors == {"state-variable-shadowing", "confusable-homoglyph"}
    for f in findings:
        assert f.severity == "medium"
        assert f.confidence == "low"
        assert f.description.startswith("[identifier-safety]")
