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
    _resolve_range,
    find_miscompilation_issues,
    find_pragma_issues,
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


# -- SOL-2023-1 fires on the .selector BASE, not on a later call token (#2673)-

# Canonical OpenZeppelin SafeERC20. The only call-shaped tokens after the
# ``.selector`` read are the argument list's own ``address(this)`` conversion
# and the enclosing calls — none of them is a side effect the advisory can drop.
SAFEERC20 = """\
pragma solidity ^0.8.20;
library SafeERC20 {
    function safeTransferFrom(IERC20 token, address from, uint256 value) internal {
        _callOptionalReturn(token, abi.encodeWithSelector(
            IERC20.transferFrom.selector, from, address(this), value));
    }
    function safeApprove(IERC20 token, address spender, uint256 value) internal {
        require((value == 0) || (token.allowance(address(this), spender) == 0), "x");
        _callOptionalReturn(token,
            abi.encodeWithSelector(token.approve.selector, spender, value));
    }
}
"""


def test_safeerc20_no_sol_2023_1():
    # The old trigger matched any call-shaped token trailing the `.selector`
    # read, so canonical SafeERC20 on ^0.8.20 raised SOL-2023-1 off the
    # `address(this)` conversion — a high-confidence false alarm in almost every
    # repo an auditor scans. (#2673)
    assert "SOL-2023-1" not in _ids(SAFEERC20)


def test_safeerc20_no_high_confidence_finding():
    # Finding level: the false alarm shipped at confidence "high", which is what
    # made it expensive — an auditor triages it before the real findings. (#2673)
    dets = {f.detector for f in scan_findings([("SafeERC20.sol", SAFEERC20)])}
    assert "compiler-miscompilation:SOL-2023-1" not in dets


def test_selector_on_type_conversion_base_quiet():
    # `IERC20(token).transfer.selector` is a cast, not a call with side effects
    # to lose, so it must stay quiet even inside an enclosing call whose `(`
    # the old span happily borrowed. (#2673)
    src = ("pragma solidity ^0.8.20;\ncontract C { function f() external {\n"
           "  g(IERC20(token).transfer.selector, address(this));\n} }\n")
    assert "SOL-2023-1" not in _ids(src)


def test_selector_on_plain_member_quiet():
    # A plain `this.f.selector` member read has no operand side effects, so the
    # advisory does not apply however the rest of the statement looks. (#2673)
    src = ("pragma solidity ^0.8.20;\ncontract C { function f(bytes4 a) external {\n"
           "  reg(this.f.selector, mutate());\n} }\n")
    assert "SOL-2023-1" not in _ids(src)


def test_selector_read_from_call_result_still_flagged():
    # Positive control for the advisory's real shape: `mutate().g.selector`
    # silently drops the `mutate()` call on a forbidden compiler. (#2673)
    src = ("pragma solidity ^0.8.10;\ncontract C { function f() external {\n"
           "  reg(mutate().g.selector);\n} }\n")
    assert "SOL-2023-1" in _ids(src)


def test_selector_read_from_call_result_quiet_on_safe_solc():
    # ... and the same source on an advisory-clean solc stays quiet: both
    # predicates (pattern AND version) are still required. (#2673)
    src = ("pragma solidity 0.8.25;\ncontract C { function f() external {\n"
           "  reg(mutate().g.selector);\n} }\n")
    assert "SOL-2023-1" not in _ids(src)


# -- a tilde range is floating, like the caret it resolves to (#2676) ---------

def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_pragma_issues([("C.sol", src)])}


def test_tilde_pragma_is_floating():
    # `~0.8.0` was classified as pinned, so a contract that can compile under
    # any 0.8.x got a clean bill of health from the floating-pragma check. (#2676)
    assert _shapes("pragma solidity ~0.8.0;") == {"floating-pragma"}


def test_tilde_and_caret_agree_with_resolve_range():
    # The two halves of the module contradicted each other: `_resolve_range`
    # gives `~0.8.0` and `^0.8.0` the identical interval while `_is_floating`
    # reported only the caret. (#2676)
    assert _resolve_range("~0.8.0") == _resolve_range("^0.8.0")
    assert _shapes("pragma solidity ~0.8.0;") == _shapes("pragma solidity ^0.8.0;")


def test_tilde_outdated_pragma_still_flagged_too():
    # A pre-0.8 tilde range floats AND lacks built-in overflow checks. (#2676)
    assert _shapes("pragma solidity ~0.7.6;") == {"floating-pragma", "outdated-pragma"}


def test_pinned_and_bounded_pragmas_stay_quiet():
    # Guard the other direction: adding `~` must not make an exact pin or an
    # explicitly bounded range read as floating. (#2676)
    assert _shapes("pragma solidity 0.8.26;") == set()
    assert _shapes("pragma solidity >=0.8.0 <0.9.0;") == set()
