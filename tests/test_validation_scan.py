"""Regression fixtures for the validation-scan comment-strip / guard fixes (#1908).

The golden positives/negatives for this pass live in
``tests/test_validation_detectors.py`` and ``tests/test_validation_cli.py``;
this module pins the #1908 findings specifically: comment stripping (a body
scan must not read ``address(0)`` out of a comment), the modifier / helper
delegation false positive, and the broadened approve-family / array-param
matchers.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.validation_scan import (
    find_validation_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_validation_issues([("C.sol", src)])}


# --- Finding 1 (Medium, false-negative): no comment stripping ---------------

ZERO_CHECK_IN_COMMENT = """
contract C {
    address public oracle;
    function setOracle(address o) external {
        // o must not be address(0)
        oracle = o;
    }
}
"""

APPROVE_IN_COMMENT = """
contract C {
    function note() external {
        // legacy path used token.approve(spender, type(uint256).max)
        doThing();
    }
}
"""


def test_zero_check_in_comment_does_not_suppress():
    # #1908: an address(0) that appears only inside a comment is not a real
    # guard -- the setter still stores an unchecked address.
    assert "missing-zero-address-check" in _shapes(ZERO_CHECK_IN_COMMENT)


def test_infinite_approve_in_comment_not_flagged():
    # #1908: an approve(...max) that lives only in a comment is not live code.
    assert "unbounded-approval" not in _shapes(APPROVE_IN_COMMENT)


# --- Finding 2 (Medium, false-positive): modifier / helper guard ------------

MODIFIER_GUARD = """
contract C {
    address public feed;
    function setFeed(address feed_) external nonZero(feed_) {
        feed = feed_;
    }
}
"""

HELPER_DELEGATION = """
contract C {
    function setFeed(address feed_) external {
        _setFeed(feed_);
    }
}
"""

HELPER_PLUS_DIRECT_STORE = """
contract C {
    address public feed;
    function setFeed(address feed_) external {
        feed = feed_;
        _afterSet(feed_);
    }
}
"""


def test_modifier_guarded_setter_quiet():
    # #1908: a nonZero(feed_) guard modifier validates the argument off the
    # inline body; reporting it as a missing check is a false positive.
    assert "missing-zero-address-check" not in _shapes(MODIFIER_GUARD)


def test_helper_delegated_setter_quiet():
    # #1908: the setter only delegates to an internal helper that owns the guard.
    assert "missing-zero-address-check" not in _shapes(HELPER_DELEGATION)


def test_helper_hook_does_not_hide_direct_store():
    # #1908 guard against over-suppression: an internal hook running beside a
    # genuinely unguarded store must NOT silence the finding.
    assert "missing-zero-address-check" in _shapes(HELPER_PLUS_DIRECT_STORE)


# --- Finding 3 (Low, false-negative): approve family + array param ----------

SAFE_APPROVE_INF = """
contract C {
    function arm(address s) external {
        token.safeApprove(s, type(uint256).max);
    }
}
"""

FORCE_APPROVE_INF = """
contract C {
    function arm(address s) external {
        token.forceApprove(s, type(uint256).max);
    }
}
"""

INTERNAL_APPROVE_INF = """
contract C {
    function arm(address s) external {
        _approve(msg.sender, s, type(uint256).max);
    }
}
"""

ADDR_ARRAY_PARAM = """
contract C {
    mapping(address => bool) public isValidator;
    function setValidators(address[] calldata validators) external {
        for (uint256 i; i < validators.length; i++) {
            isValidator[validators[i]] = true;
        }
    }
}
"""


def test_safe_approve_infinite_flagged():
    # #1908: \\bapprove missed safeApprove (capital A after the safe prefix).
    assert "unbounded-approval" in _shapes(SAFE_APPROVE_INF)


def test_force_approve_infinite_flagged():
    assert "unbounded-approval" in _shapes(FORCE_APPROVE_INF)


def test_internal_approve_infinite_flagged():
    # #1908: \\bapprove missed _approve (no word boundary after the underscore).
    assert "unbounded-approval" in _shapes(INTERNAL_APPROVE_INF)


def test_address_array_param_flagged():
    # #1908: the param regex missed `address[] validators` array params.
    assert "missing-zero-address-check" in _shapes(ADDR_ARRAY_PARAM)


# --- regressions: pre-existing behaviour preserved --------------------------

PLAIN_INF_APPROVE = """
contract C {
    function arm(address s) external {
        token.approve(s, type(uint256).max);
    }
}
"""

BOUNDED_APPROVE = """
contract C {
    function arm(address s, uint256 a) external {
        token.approve(s, a);
    }
}
"""

INLINE_GUARDED_SETTER = """
contract C {
    address public oracle;
    function setOracle(address o) external {
        require(o != address(0), "zero");
        oracle = o;
    }
}
"""

PLAIN_UNCHECKED_SETTER = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner {
        feed = newFeed;
    }
}
"""


def test_plain_infinite_approve_still_flagged():
    assert "unbounded-approval" in _shapes(PLAIN_INF_APPROVE)


def test_bounded_approve_quiet():
    assert "unbounded-approval" not in _shapes(BOUNDED_APPROVE)


def test_inline_zero_guard_quiet():
    assert "missing-zero-address-check" not in _shapes(INLINE_GUARDED_SETTER)


def test_plain_unchecked_setter_still_flagged():
    assert "missing-zero-address-check" in _shapes(PLAIN_UNCHECKED_SETTER)


def test_scan_findings_wires_detector_and_severity():
    findings = scan_findings([("C.sol", PLAIN_INF_APPROVE)])
    approvals = [f for f in findings if f.detector == "unbounded-approval"]
    assert approvals, "expected an unbounded-approval finding"
    assert approvals[0].severity == "low"
    assert approvals[0].description.startswith("[input-validation]")
