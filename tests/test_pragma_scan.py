"""Regression tests for pragma_scan comment/string stripping (#1874).

The compiler-miscompilation pass matched advisory trigger patterns
(``ecrecover(``, ``abi.encodeCall(``, ``assembly`` ...) over raw source, so a
pattern appearing only inside a comment or string literal — combined with an
intersecting pragma — leaked a ``compiler-miscompilation:<SOL-ID>`` finding at
confidence "high". The fix strips comments/strings before matching; the version
math is unchanged.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.pragma_scan import (
    find_miscompilation_issues,
    scan_findings,
)


def _ids(src: str) -> set[str]:
    return {mi.sol_id for mi in find_miscompilation_issues([("C.sol", src)])}


# -- the Medium finding: advisory pattern only in a comment/string -----------

# The exact example from the issue: a forbidden pre-0.4.14 pragma plus an
# ``ecrecover(`` that lives only in a line comment must not raise SOL-2016-1.
ECRECOVER_LINE_COMMENT = """\
pragma solidity ^0.4.10;
// historically ecrecover(hash, v, r, s) had no validation
contract C {}
"""

ECRECOVER_BLOCK_COMMENT = """\
pragma solidity ^0.4.10;
/* legacy note:
   ecrecover(hash, v, r, s) used to skip validation
*/
contract C {}
"""

ECRECOVER_STRING_LITERAL = """\
pragma solidity ^0.4.10;
contract C {
    string doc = "call ecrecover(hash, v, r, s) here";
}
"""

# abi.encodeCall in a comment, with a pragma intersecting SOL-2022-1's range.
ENCODECALL_COMMENT = """\
pragma solidity ^0.8.12;
contract C {
    // reminder: abi.encodeCall(I.f, (x)) can mis-encode literals
    function f() external {}
}
"""


def test_ecrecover_in_line_comment_no_miscomp():
    assert "SOL-2016-1" not in _ids(ECRECOVER_LINE_COMMENT)


def test_ecrecover_in_block_comment_no_miscomp():
    assert "SOL-2016-1" not in _ids(ECRECOVER_BLOCK_COMMENT)


def test_ecrecover_in_string_literal_no_miscomp():
    assert "SOL-2016-1" not in _ids(ECRECOVER_STRING_LITERAL)


def test_encodecall_in_comment_no_miscomp():
    assert "SOL-2022-1" not in _ids(ENCODECALL_COMMENT)


def test_pragma_only_in_comment_no_miscomp():
    # A pragma that lives only inside a comment must not anchor a finding even
    # when the trigger pattern is real code.
    src = (
        "// pragma solidity ^0.4.10;\n"
        "contract C { function f() public { ecrecover(h, v, r, s); } }\n"
    )
    assert _ids(src) == set()


# -- positive controls: real code must still be flagged ----------------------

def test_ecrecover_in_code_still_flagged():
    src = (
        "pragma solidity ^0.4.10;\n"
        "contract C { function f() public { ecrecover(h, v, r, s); } }\n"
    )
    assert "SOL-2016-1" in _ids(src)


def test_encodecall_in_code_still_flagged():
    src = (
        "pragma solidity ^0.8.12;\n"
        "contract C { function f() external { abi.encodeCall(I.g, (x)); } }\n"
    )
    assert "SOL-2022-1" in _ids(src)


# -- finding-level: the high-confidence leak is gone -------------------------

def test_scan_findings_drops_high_confidence_comment_fp():
    findings = scan_findings([("C.sol", ECRECOVER_LINE_COMMENT)])
    detectors = {f.detector for f in findings}
    assert "compiler-miscompilation:SOL-2016-1" not in detectors


def test_scan_findings_keeps_real_high_confidence_hit():
    src = (
        "pragma solidity ^0.4.10;\n"
        "contract C { function f() public { ecrecover(h, v, r, s); } }\n"
    )
    findings = scan_findings([("C.sol", src)])
    hit = [f for f in findings if f.detector == "compiler-miscompilation:SOL-2016-1"]
    assert hit and hit[0].confidence == "high"


# -- line-number math survives stripping (offsets preserved) -----------------

def test_line_number_preserved_after_strip():
    src = (
        "// SPDX-License-Identifier: MIT\n"
        "pragma solidity ^0.4.10;\n"
        "contract C { function f() public { ecrecover(h, v, r, s); } }\n"
    )
    issue = next(mi for mi in find_miscompilation_issues([("C.sol", src)])
                 if mi.sol_id == "SOL-2016-1")
    assert issue.line == 2
