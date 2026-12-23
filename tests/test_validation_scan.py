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


# -- review-defect regressions (#2647, #2803) --------------------------------


# `missing-zero-address-check` never verified the address argument was actually
# stored, although its rationale text asserts "stores an address argument (…)":
# any reachable setter-named function with an address parameter and no literal
# `address(0)` fired. The verbatim UniswapV2Router02.addLiquidity — which stores
# nothing at all — was reported. (#2647)
UNISWAP_ADD_LIQUIDITY = """
contract Router {
    function addLiquidity(
        address tokenA,
        address tokenB,
        uint amountADesired,
        uint amountBDesired,
        uint amountAMin,
        uint amountBMin,
        address to,
        uint deadline
    ) external virtual override ensure(deadline) returns (uint a, uint b, uint l) {
        (a, b) = _addLiquidity(tokenA, tokenB, amountADesired, amountBDesired,
                               amountAMin, amountBMin);
        address pair = UniswapV2Library.pairFor(factory, tokenA, tokenB);
        TransferHelper.safeTransferFrom(tokenA, msg.sender, pair, a);
        l = IUniswapV2Pair(pair).mint(to);
    }
}
"""

BASE_CTOR_DELEGATION = """
contract Token is Ownable {
    constructor(address initialOwner) Ownable(initialOwner) {}
}
"""

REAL_UNGUARDED_STORE = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner { feed = newFeed; }
}
"""


def test_function_that_stores_nothing_is_not_reported():
    assert "missing-zero-address-check" not in _shapes(UNISWAP_ADD_LIQUIDITY)


def test_base_constructor_initialiser_is_delegation():
    assert "missing-zero-address-check" not in _shapes(BASE_CTOR_DELEGATION)


def test_real_unguarded_store_still_reported():
    """The control: the detector must still catch what it exists for."""
    assert "missing-zero-address-check" in _shapes(REAL_UNGUARDED_STORE)


# Only the FIRST address parameter was examined, and the inline guard test was
# body-wide, so a guard on one parameter silently cleared every other address
# parameter of the same function. (#2803)
TWO_PARAMS_ONE_GUARDED = """
contract C {
    address public feed;
    address public treasury;
    function configure(address newFeed, address newTreasury) external onlyOwner {
        require(newFeed != address(0), "zero feed");
        feed = newFeed;
        treasury = newTreasury;
    }
}
"""

TWO_PARAMS_BOTH_GUARDED = """
contract C {
    address public feed;
    address public treasury;
    function configure(address newFeed, address newTreasury) external onlyOwner {
        require(newFeed != address(0), "zero feed");
        require(newTreasury != address(0), "zero treasury");
        feed = newFeed;
        treasury = newTreasury;
    }
}
"""


def _issues(src):
    from audit_core.phases.p3_automated_triage.validation_scan import (
        find_validation_issues,
    )
    return [i for i in find_validation_issues([("C.sol", src)])
            if i.shape == "missing-zero-address-check"]


def test_second_unguarded_parameter_is_reported():
    rationales = [i.rationale for i in _issues(TWO_PARAMS_ONE_GUARDED)]
    assert len(rationales) == 1
    assert "newTreasury" in rationales[0]


def test_both_guarded_is_quiet():
    assert _issues(TWO_PARAMS_BOTH_GUARDED) == []


def test_neither_guarded_reports_both():
    src = TWO_PARAMS_ONE_GUARDED.replace(
        '        require(newFeed != address(0), "zero feed");\n', "")
    rationales = [i.rationale for i in _issues(src)]
    assert len(rationales) == 2
    assert any("newFeed" in r for r in rationales)
    assert any("newTreasury" in r for r in rationales)


def test_guard_on_an_unrelated_local_does_not_clear_a_parameter():
    """A body-wide `address(0)` test let an unrelated guard clear the real
    parameter; the check is per-parameter now. (#2803)"""
    src = """
contract C {
    address public feed;
    function setFeed(address newFeed) external onlyOwner {
        address cached = feed;
        require(cached != address(0), "not initialised");
        feed = newFeed;
    }
}
"""
    assert [i.rationale for i in _issues(src)]


def test_one_zero_address_finding_per_contract_keeps_every_parameter():
    # The contract needs one decision. Which arguments it is about must survive.
    from audit_core.phases.p3_automated_triage.validation_scan import scan_findings

    src = (
        "contract C {\n"
        "  constructor(address a_, address b_) { a = a_; b = b_; }\n"
        "  function setC(address c_) external { c = c_; }\n"
        "}\n")
    (f,) = [x for x in scan_findings([("C.sol", src)])
            if x.detector == "missing-zero-address-check"]
    assert (f.line, f.otherLines) == (2, [3])
    assert "(a_)" in f.description
    assert f.description.endswith("Same in this contract: line 2 (b_), line 3 (c_)")
