"""Regression tests for the access-control pass comment/string stripping (#1869).

The golden fixtures for ``find_access_issues`` live in ``test_access_detectors.py``;
this file covers the #1869 fix: ``find_access_issues`` used to scan raw source, so
function-shaped code parked in a comment tripped the detectors. Two reproduced FPs:
``// example: function initialize() public { owner = msg.sender; }`` fired
``unprotected-initializer``, and ``// ... require(tx.origin == owner) ...`` fired
``tx-origin-auth``. ``strip_noncode`` now blanks comments/strings first while
preserving byte offsets, so reported line numbers still hold.
"""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.access_scan import (
    find_access_issues,
    scan_findings,
)


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_access_issues([("A.sol", src)])}


class TestInitializerCommentStripping:
    def test_line_comment_initializer_quiet(self):
        # #1869: the exact FP the issue names — a function-shaped example in a
        # line comment must not fire unprotected-initializer.
        src = """
        contract C {
            // example: function initialize() public { owner = msg.sender; }
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_block_comment_initializer_quiet(self):
        src = """
        contract C {
            /* function initialize(address o) external { owner = o; } */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_multiline_block_comment_initializer_quiet(self):
        src = """
        contract C {
            /*
             * function initialize(address o) public {
             *     owner = o;
             * }
             */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_natspec_initializer_quiet(self):
        src = """
        contract C {
            /** @dev function initialize() public { owner = msg.sender; } */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()


class TestTxOriginCommentStripping:
    def test_line_comment_tx_origin_quiet(self):
        # #1869: the other reproduced FP — a warning-style comment mentioning
        # tx.origin == owner must not fire tx-origin-auth.
        src = """
        contract C {
            function withdraw() external {
                // never write require(tx.origin == owner) here
                pay();
            }
        }
        """
        assert _shapes(src) == set()

    def test_block_comment_tx_origin_quiet(self):
        src = """
        contract C {
            function withdraw() external {
                /* if (tx.origin == owner) { pay(); } */
                _pay();
            }
        }
        """
        assert _shapes(src) == set()


class TestOverStrippingGuards:
    def test_live_initializer_still_flagged(self):
        assert "unprotected-initializer" in _shapes(
            "contract C { function initialize(address o) external { owner = o; } }")

    def test_live_tx_origin_still_flagged(self):
        assert "tx-origin-auth" in _shapes(
            "contract C { function withdraw() external {"
            " require(tx.origin == owner); pay(); } }")

    def test_live_setter_still_flagged(self):
        assert "unprotected-setter" in _shapes(
            "contract C { address owner;"
            " function setOwner(address o) external { owner = o; } }")

    def test_commented_and_live_initializer_only_live_fires(self):
        # A commented-out initializer and a real one: only the live one fires,
        # and exactly once.
        src = """
        contract C {
            // function initialize(address o) external { owner = o; }
            function initialize(address o) external { owner = o; }
        }
        """
        issues = [i for i in find_access_issues([("A.sol", src)])
                  if i.shape == "unprotected-initializer"]
        assert len(issues) == 1


class TestOffsetPreservation:
    def test_line_number_unchanged_by_stripping(self):
        # strip_noncode blanks spans to same-length spaces and keeps newlines, so
        # a multi-line comment above the live initializer must not shift its line.
        src = (
            "contract C {\n"                              # line 1
            "    /* function initialize() public {\n"     # line 2
            "         owner = msg.sender;\n"              # line 3 (inside comment)
            "    } */\n"                                  # line 4
            "    function initialize(address o) external { owner = o; }\n"  # line 5
            "}\n"
        )
        issues = [i for i in find_access_issues([("A.sol", src)])
                  if i.shape == "unprotected-initializer"]
        assert len(issues) == 1
        assert issues[0].line == 5


class TestScanFindings:
    def test_scan_findings_ignores_commented_initializer(self):
        src = """
        contract C {
            // function initialize() public { owner = msg.sender; }
            function ok() external pure {}
        }
        """
        assert scan_findings([("A.sol", src)]) == []
