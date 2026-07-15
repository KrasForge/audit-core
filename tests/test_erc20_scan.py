"""Regression tests for the ERC20 return-value pass comment/string stripping (#1890).

The golden fixtures for ``find_erc20_issues`` live in ``test_erc20_detectors.py``;
this file covers the #1890 fix. ``_BARE_CALL_RE`` used to run on raw source, so a
bare ``token.transfer(...)`` / ``token.approve(...)`` that *starts a line* inside a
``/* ... */`` block comment (or sits after a ``;`` inside a comment/string) was
flagged, because the MULTILINE ``^`` (and the ``;``) satisfies the
``(?:^|[;{}])`` statement boundary. ``strip_noncode`` now blanks those spans first
while preserving byte offsets, so reported line numbers still hold. (Single-line
``//`` code is inert either way -- the ``//`` marker precedes the receiver -- and is
kept here only as a guard.)
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.erc20_scan import (
    find_erc20_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_erc20_issues([("C.sol", src)])}


class TestBlockCommentStripping:
    def test_linestart_call_in_block_quiet(self):
        # A call that begins a line inside a /* */ block: the MULTILINE ^ boundary
        # matched it before the fix.
        src = """
        contract C {
        /*
        token.transfer(to, amount);
        */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_multi_call_block_quiet(self):
        # The exact scenario the issue names: a block with an approve and a
        # transfer inside it yielded both unchecked-erc20-approve and -transfer.
        src = """
        contract C {
        /* disabled:
        token.approve(spender, 0);
        token.transfer(to, amount);
        */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_semicolon_boundary_in_block_quiet(self):
        # A call after a `;` inside a block comment: the `;` boundary matched it.
        src = """
        contract C {
            function f() external {
                /* foo();
                token.transferFrom(a, b, amount); */
            }
        }
        """
        assert _shapes(src) == set()


class TestStringLiteralStripping:
    def test_string_with_semicolon_boundary_quiet(self):
        # A `;` inside a string literal was a statement boundary before the fix, so
        # the following text was scanned as a call.
        src = (
            "contract C { function note() external pure {"
            ' string memory s = "reset; token.transfer(to, amount);"; } }'
        )
        assert _shapes(src) == set()


class TestLineCommentGuard:
    def test_line_comment_stays_quiet(self):
        # `//` code is inert with or without the fix (the marker precedes the
        # receiver); kept as a guard against over-stripping the other way.
        src = """
        contract C {
            function f() external {
                uint256 x = 1; // token.transfer(to, amount);
            }
        }
        """
        assert _shapes(src) == set()


class TestOverStrippingGuards:
    def test_live_transfer_still_flagged(self):
        assert "unchecked-erc20-transfer" in _shapes(
            "function f() external { token.transfer(to, amount); }")

    def test_live_approve_still_flagged(self):
        assert "unchecked-erc20-approve" in _shapes(
            "function f() external { token.approve(spender, amount); }")

    def test_live_call_beside_block_comment_flagged(self):
        # A commented-out call (which fired before the fix) and a real one in the
        # same contract: only the live one fires, and exactly once.
        src = """
        contract C {
        /*
        token.transfer(a, b);
        */
            function pay(address to, uint256 amount) external {
                token.transfer(to, amount);
            }
        }
        """
        issues = find_erc20_issues([("C.sol", src)])
        assert len(issues) == 1
        assert issues[0].shape == "unchecked-erc20-transfer"


class TestOffsetPreservation:
    def test_line_number_unchanged_by_stripping(self):
        # strip_noncode blanks spans to same-length spaces and keeps newlines, so a
        # multi-line comment above the live call must not shift its line number
        # (the commented call on line 3 also fired before the fix).
        src = (
            "contract C {\n"                 # line 1
            "/* commented\n"                  # line 2
            "token.transfer(x, y);\n"         # line 3 (inside comment, fired pre-fix)
            "*/\n"                            # line 4
            "    function pay(address to, uint256 amount) external {\n"  # line 5
            "        token.transfer(to, amount);\n"  # line 6 (live)
            "    }\n"
            "}\n"
        )
        issues = find_erc20_issues([("C.sol", src)])
        assert len(issues) == 1
        assert issues[0].line == 6


class TestScanFindings:
    def test_scan_findings_ignores_block_comment(self):
        # End-to-end through the static-analysis entry point, not just the raw pass.
        src = """
        contract C {
        /* disabled:
        token.approve(spender, 0);
        token.transfer(to, amount);
        */
            function ok() external pure {}
        }
        """
        assert scan_findings([("C.sol", src)]) == []
