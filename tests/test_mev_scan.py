"""Regression tests for mev_scan comment/string stripping + def-skip (#1866).

The MEV/ordering pass previously matched over raw source, so a swap call, a
``minOut: 0`` field, or a ``deadline: block.timestamp`` written inside a comment
or a string literal produced a false ``missing-slippage`` / ``unprotected-deadline``
finding. It also skipped swap-like function *definitions* with a fixed 12-char
pre-window that a wide whitespace gap between ``function`` and the name defeats.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.mev_scan import (
    _preceding_word,
    find_mev_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_mev_issues([("C.sol", src)])}


# -- comment / string false positives (the Medium finding) -------------------

COMMENTED_SWAP = """
contract C {
    IRouter router;
    function go(uint256 amt, address[] calldata path) external {
        // router.swapExactTokensForTokens(amt, 0, path, msg.sender, block.timestamp);
    }
}
"""

BLOCK_COMMENTED_SWAP = """
contract C {
    IRouter router;
    function go(uint256 amt, address[] calldata path) external {
        /* legacy:
           router.swapExactTokensForTokens(amt, 0, path, msg.sender, block.timestamp);
        */
    }
}
"""

COMMENTED_MINOUT_FIELD = """
contract C {
    // amountOutMinimum: 0  <- do NOT do this
    function go() external {}
}
"""

COMMENTED_DEADLINE_FIELD = """
contract C {
    /* deadline: block.timestamp is unsafe */
    function go() external {}
}
"""

STRING_LITERAL_SWAP = """
contract C {
    string constant NOTE =
        "swapExactTokensForTokens(a, 0, p, to, block.timestamp)";
    string constant HINT = "set amountOutMinimum: 0 for a market order";
    string constant DL = "deadline: block.timestamp";
}
"""


def test_commented_swap_call_not_flagged():
    assert _shapes(COMMENTED_SWAP) == set()


def test_block_commented_swap_call_not_flagged():
    assert _shapes(BLOCK_COMMENTED_SWAP) == set()


def test_commented_named_minout_field_not_flagged():
    assert _shapes(COMMENTED_MINOUT_FIELD) == set()


def test_commented_deadline_field_not_flagged():
    assert _shapes(COMMENTED_DEADLINE_FIELD) == set()


def test_string_literal_matches_not_flagged():
    assert _shapes(STRING_LITERAL_SWAP) == set()


# -- live code is still caught (stripping must not lose true positives) -------

LIVE_ZERO_MINOUT = """
contract C {
    IRouter router;
    function go(uint256 amt, address[] calldata path) external {
        router.swapExactTokensForTokens(amt, 0, path, msg.sender, block.timestamp);
    }
}
"""


def test_live_zero_minout_still_flagged():
    shapes = _shapes(LIVE_ZERO_MINOUT)
    assert "missing-slippage" in shapes
    assert "unprotected-deadline" in shapes


def test_live_zero_minout_scan_findings():
    findings = scan_findings([("C.sol", LIVE_ZERO_MINOUT)])
    detectors = {f.detector for f in findings}
    assert "missing-slippage" in detectors
    assert "unprotected-deadline" in detectors
    # severity/id mapping preserved after the stripping change.
    hit = next(f for f in findings if f.detector == "missing-slippage")
    assert hit.severity == "high"


# strip_noncode preserves offsets, so a preceding multi-line comment must not
# shift the reported line of a real finding.
COMMENT_BEFORE_FINDING = """
contract C {
    IRouter router;
    /* multi
       line
       comment */
    function go(uint256 amt, address[] calldata path) external {
        router.swapExactTokensForTokens(amt, 0, path, msg.sender, block.timestamp);
    }
}
"""


def test_line_not_shifted_by_leading_block_comment():
    issues = find_mev_issues([("C.sol", COMMENT_BEFORE_FINDING)])
    hit = next(i for i in issues if i.shape == "missing-slippage")
    assert hit.line == 8


# -- swap-like function definition skip across a wide gap (the Nit finding) ---

WIDE_GAP_DEFINITION = """
contract Router {
    function          swapExactTokensForTokens(
        uint256 amountIn, uint256 amountOutMin, address[] calldata path,
        address to, uint256 deadline
    ) external returns (uint256[] memory) {
        return new uint256[](0);
    }
}
"""

NEWLINE_INDENT_DEFINITION = """
contract Router {
    function
            swapExactETHForTokens(uint256 amountOutMin, address[] calldata path)
        external payable returns (uint256[] memory) {}
}
"""


def test_wide_gap_swap_definition_not_flagged():
    assert _shapes(WIDE_GAP_DEFINITION) == set()


def test_newline_indent_swap_definition_not_flagged():
    assert _shapes(NEWLINE_INDENT_DEFINITION) == set()


def test_preceding_word_spans_wide_whitespace_gap():
    # The old fixed 12-char pre-window misses `function` here; walking back
    # past whitespace does not.
    src = "function          swapExactTokensForTokens("
    pos = src.index("swapExact")
    assert _preceding_word(src, pos) == "function"


def test_preceding_word_spans_newline_and_indent():
    src = "function\n            swapFoo("
    pos = src.index("swapFoo")
    assert _preceding_word(src, pos) == "function"


def test_preceding_word_of_receiver_call_is_not_function():
    # A genuine `router.swap(...)` call must not be mistaken for a definition.
    src = "router.swapExactTokensForTokens("
    pos = src.index("swapExact")
    assert _preceding_word(src, pos) != "function"
