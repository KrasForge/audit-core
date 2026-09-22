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


class TestCastReceiverAndNamedArguments:
    """#3702 -- two ordinary Solidity surface forms this pass could not see, each
    of which suppressed the finding on its own.

    The receiver was matched as an identifier chain, which cannot span the paren
    group of a cast (``IERC20(address(uint160(uint256(t))))``), and a named
    argument list (``transfer({to: to, amount: amount})``) counted as one
    positional argument and so failed the ERC20 arity check. A contract using
    both -- the idiomatic way to call a token held as ``bytes32`` -- reported a
    clean unchecked-transfer result while discarding two return bools on its main
    value paths.
    """

    def test_cast_receiver_positional_args(self):
        assert _shapes("f() { IERC20(address(t)).transfer(to, amount); }") == {
            "unchecked-erc20-transfer"}

    def test_identifier_receiver_named_args(self):
        assert _shapes("f() { token.transfer({ to: to, amount: amount }); }") == {
            "unchecked-erc20-transfer"}

    def test_cast_receiver_named_args(self):
        src = ("f() { IERC20Upgradeable(address(uint160(uint256(tokenAddress))))"
               ".transfer({ to: to, amount: amount }); }")
        assert _shapes(src) == {"unchecked-erc20-transfer"}

    def test_cast_receiver_named_args_transfer_from(self):
        src = ("f() { IERC20Upgradeable(address(uint160(uint256(t))))"
               ".transferFrom({ from: a, to: b, amount: c }); }")
        assert _shapes(src) == {"unchecked-erc20-transfer"}

    def test_call_expression_receiver(self):
        assert _shapes("f() { getToken(id).transfer(to, amount); }") == {
            "unchecked-erc20-transfer"}

    def test_cast_receiver_approve(self):
        assert _shapes("f() { IERC20(t).approve(spender, amount); }") == {
            "unchecked-erc20-approve"}


class TestCastReceiverStillDiscriminates:
    """The did-you-loosen-it guard for #3702. Admitting cast receivers and named
    arguments must not turn this into a substring match: the safe wrappers, the
    ETH send, the consumed-boolean forms and ERC721 must all still be excluded.
    """

    def test_safe_wrapper_never_reported(self):
        assert _shapes(
            "f() { IERC20Upgradeable(address(uint160(uint256(t))))"
            ".safeTransfer({ to: to, value: amount }); }") == set()
        assert _shapes("f() { IERC20(t).safeTransferFrom(a, b, c); }") == set()

    def test_raw_and_wrapped_in_one_body_reports_only_the_raw_arm(self):
        # The shape the target ships: a ``useTransfer`` bool picking between a raw
        # call and a SafeERC20 call in the two arms of one if/else. Only the raw
        # arm is a finding, and the wrapper in the sibling arm must not suppress
        # it nor be reported alongside it.
        src = (
            "function _exec(bool useTransfer, bytes32 t, address to, uint256 amount) private {\n"
            "    if (useTransfer) {\n"
            "        IERC20Upgradeable(address(uint160(uint256(t)))).transfer("
            "{ to: to, amount: amount });\n"   # line 3 -- the finding
            "    } else {\n"
            "        IERC20Upgradeable(address(uint160(uint256(t)))).safeTransfer("
            "{ to: to, value: amount });\n"
            "    }\n"
            "}\n"
        )
        issues = find_erc20_issues([("C.sol", src)])
        assert [(i.shape, i.line) for i in issues] == [
            ("unchecked-erc20-transfer", 3)]

    def test_eth_send_with_cast_receiver_not_reported(self):
        # The arity check is what excludes ETH sends now that the receiver may
        # hold a paren group; ``payable(x).transfer(v)`` takes one argument.
        assert _shapes("f() { payable(msg.sender).transfer(amount); }") == set()
        assert _shapes("f() { recipient.transfer(amount); }") == set()

    def test_consumed_boolean_not_reported(self):
        assert _shapes("f() { require(IERC20(t).transfer(to, amount)); }") == set()
        assert _shapes(
            'f() { require(IERC20(t).transfer({to: a, amount: b}), "x"); }') == set()
        assert _shapes("f() { bool ok = IERC20(t).transfer(to, amount); }") == set()
        assert _shapes("f() { if (!IERC20(t).transfer(to, amount)) revert(); }") == set()
        assert _shapes("f() { return IERC20(t).transfer(to, amount); }") == set()

    def test_multiline_require_wrapper_not_reported(self):
        # The old whole-statement regex started at a line boundary and ran its
        # lazy argument match past the require's message argument to the closing
        # ``;``, reporting a require-guarded transfer as unchecked. The snippet it
        # produced ended ``, );``, which is not a statement.
        src = (
            "function deposit(uint256 _amount) external {\n"
            "  require(\n"
            "    underlying.transferFrom(msg.sender, address(this), _amount),\n"
            '    "Must receive tokens"\n'
            "  );\n"
            "}\n"
        )
        assert find_erc20_issues([("C.sol", src)]) == []

    def test_erc721_named_arguments_not_reported_as_erc20(self):
        # ERC721 transferFrom returns void, so it carries no unchecked-return
        # concern. The token-id discriminator has to recognise the named form
        # (``{..., tokenId: id}``) as well as the positional tail (``, tokenId)``).
        assert _shapes(
            "f() { nft.transferFrom({from: a, to: b, tokenId: id}); }") == set()
        assert _shapes("f() { IERC721(nft).transferFrom(a, b, tokenId); }") == set()
        assert _shapes("f() { nft.transferFrom(a, b, tokenId); }") == set()

    def test_named_group_is_not_confused_with_a_struct_literal(self):
        # ``S({a: 1, b: 2})`` is one positional argument, not two named ones:
        # Solidity's brace literal always carries its type, so only an argument
        # list that IS a brace group is the named-argument form.
        assert _shapes("f() { pool.transfer(S({a: 1, b: 2})); }") == set()
