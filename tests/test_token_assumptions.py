"""Tests for the unsafe token-assumption detector (#263)."""

from __future__ import annotations

from audit_core.phases.p3_automated_triage.token_assumptions import find_token_issues


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_token_issues([("T.sol", src)])}


class TestUncheckedTransfer:
    def test_bare_transfer_flags(self):
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transfer(to, amount); }")

    def test_bare_transfer_from_flags(self):
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transferFrom(a, b, amount); }")

    def test_require_wrapped_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            'function f() external { require(IERC20(t).transfer(to, amount), "fail"); }')

    def test_safe_transfer_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { IERC20(t).safeTransfer(to, amount); }")

    def test_ether_send_not_flagged(self):
        # payable(x).transfer(amount) is a 1-arg ether send, not an ERC20 transfer
        assert "unchecked-transfer" not in _shapes(
            "function f() external { payable(to).transfer(amount); }")

    def test_assigned_return_is_quiet(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { bool ok = IERC20(t).transfer(to, amount); }")


class TestErc721NotUncheckedTransfer:
    # An ERC721 transferFrom returns void, so it has no boolean to check; the
    # unsafe-erc721-transfer detector owns that line. Flagging it as an ERC20
    # unchecked-transfer is a false positive (surfaced by the detector benchmark).
    def test_ierc721_cast_not_flagged(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { IERC721(nft).transferFrom(msg.sender, to, tokenId); }")

    def test_erc721_cast_not_flagged(self):
        assert "unchecked-transfer" not in _shapes(
            "function f() external { ERC721(nft).transferFrom(a, b, tokenId); }")

    def test_tokenid_named_arg_not_flagged(self):
        # No explicit cast, but the id-named final argument marks it as an NFT move.
        assert "unchecked-transfer" not in _shapes(
            "function f() external { nft.transferFrom(from_, to, tokenId); }")

    def test_erc20_transfer_from_still_flagged(self):
        # Guard against over-exclusion: a plain ERC20 transferFrom still fires.
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transferFrom(a, b, amount); }")


class TestFeeOnTransfer:
    def test_credit_without_measure_flags(self):
        src = """
        function deposit(uint256 amount) external {
            require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
            balances[msg.sender] += amount;
        }
        """
        assert "fee-on-transfer" in _shapes(src)

    def test_nft_stake_not_flagged(self):
        # An ERC721 stake credits a token count (+= 1); NFTs have no
        # fee-on-transfer / rebasing semantics, so this must stay quiet.
        src = """
        function stake(uint256 tokenId) external {
            IERC721(nft).transferFrom(msg.sender, address(this), tokenId);
            stakedCount[msg.sender] += 1;
        }
        """
        assert "fee-on-transfer" not in _shapes(src)

    def test_mixed_nft_and_erc20_still_flags(self):
        # A body with both an NFT move and a real ERC20 transferFrom is still a
        # fee-on-transfer risk on the fungible leg.
        src = """
        function f(uint256 tokenId, uint256 amount) external {
            IERC721(nft).transferFrom(msg.sender, address(this), tokenId);
            IERC20(t).transferFrom(msg.sender, address(this), amount);
            balances[msg.sender] += amount;
        }
        """
        assert "fee-on-transfer" in _shapes(src)

    def test_balance_measured_is_quiet(self):
        src = """
        function deposit(uint256 amount) external {
            uint256 before = IERC20(t).balanceOf(address(this));
            require(IERC20(t).transferFrom(msg.sender, address(this), amount), "f");
            uint256 received = IERC20(t).balanceOf(address(this)) - before;
            balances[msg.sender] += received;
        }
        """
        assert _shapes(src) == set()


class TestUnsafeApprove:
    def test_raw_nonzero_approve_flags(self):
        assert "unsafe-approve" in _shapes(
            "function f() external { IERC20(t).approve(spender, amount); }")

    def test_safe_approve_is_quiet(self):
        assert "unsafe-approve" not in _shapes(
            "function f() external { IERC20(t).forceApprove(spender, amount); }")

    def test_safe_increase_allowance_is_quiet(self):
        assert "unsafe-approve" not in _shapes(
            "function f() external { IERC20(t).safeIncreaseAllowance(spender, x); }")

    def test_zero_reset_is_quiet(self):
        assert "unsafe-approve" not in _shapes(
            "function f() external { IERC20(t).approve(spender, 0); }")

    def test_erc721_approve_not_flagged(self):
        # ERC721 approve(to, tokenId) returns void: no allowance, no return value,
        # so the ERC20 unsafe-approve concerns do not apply.
        assert "unsafe-approve" not in _shapes(
            "function f() external { IERC721(nft).approve(operator, tokenId); }")

    def test_erc721_approve_tokenid_arg_not_flagged(self):
        assert "unsafe-approve" not in _shapes(
            "function f() external { nft.approve(spender, tokenId); }")


class TestErc777:
    def test_tokens_received_hook_flags(self):
        src = """
        contract Vault {
            function tokensReceived(address, address, address, uint256, bytes calldata, bytes calldata)
                external { balances[msg.sender] += 1; }
        }
        """
        assert "erc777-reentrancy" in _shapes(src)

    def test_plain_erc20_is_quiet(self):
        assert "erc777-reentrancy" not in _shapes(
            "function f() external { IERC20(t).safeTransfer(to, amount); }")


class TestHardcodedDecimals:
    def test_scale_with_token_op_flags(self):
        src = """
        function price(uint256 amount) external {
            uint256 scaled = amount * 1e18 / IERC20(t).balanceOf(address(this));
            IERC20(t).safeTransfer(msg.sender, scaled);
        }
        """
        assert "hardcoded-decimals" in _shapes(src)

    def test_scale_without_token_op_is_quiet(self):
        src = """
        function ratio(uint256 a, uint256 b) external pure returns (uint256) {
            return a * 1e18 / b;
        }
        """
        assert "hardcoded-decimals" not in _shapes(src)


class TestCommentAndStringStripping:
    # #1680: a raw transfer that appears only inside a block comment / string.
    def test_block_comment_only_quiet(self):
        src = """
        contract C {
            /* IERC20(t).transfer(to, amount); */
            function ok() external pure {}
        }
        """
        assert _shapes(src) == set()

    def test_string_literal_only_quiet(self):
        src = 'function note() external pure returns (string memory) {'\
              ' return "IERC20(t).transfer(to, amount)"; }'
        assert _shapes(src) == set()

    def test_live_transfer_still_flagged(self):
        # over-stripping guard: real code is still detected.
        assert "unchecked-transfer" in _shapes(
            "function f() external { IERC20(t).transfer(to, amount); }")


class TestIfGuardBeforeCall:
    # #1896: `\bif\s*\(` in _CONSUMED_RE also suppressed a guard *before* the
    # call, whose boolean return is still discarded.
    def test_guard_before_call_flags(self):
        # `if (cond) token.transfer(...);` -- the return is still ignored.
        assert "unchecked-transfer" in _shapes(
            "function f() external { if (amount > 0) IERC20(t).transfer(to, amount); }")

    def test_guard_before_call_flags_no_braces(self):
        assert "unchecked-transfer" in _shapes(
            "function f() external { if (ok) IERC20(t).transferFrom(a, b, amount); }")

    def test_call_inside_condition_still_quiet(self):
        # Over-correction guard: `if (!token.transfer(...))` genuinely consumes
        # the return in the condition and must stay quiet.
        assert "unchecked-transfer" not in _shapes(
            "function f() external { if (!IERC20(t).transfer(to, amount)) revert(); }")

    def test_multiline_condition_check_still_quiet(self):
        src = """
        function f() external {
            if (
                !IERC20(t).transfer(to, amount)
            ) revert();
        }
        """
        assert "unchecked-transfer" not in _shapes(src)


class TestMultiLineTransfer:
    # #1896: _TRANSFER_RE needed the 2-arg comma on the same line, so a transfer
    # whose arguments wrap across lines was missed.
    def test_multiline_transfer_flags(self):
        src = """
        function f() external {
            IERC20(t).transfer(
                to,
                amount
            );
        }
        """
        assert "unchecked-transfer" in _shapes(src)

    def test_multiline_ether_send_not_flagged(self):
        # Over-detection guard: a 1-arg ether send spanning lines is not ERC20.
        src = """
        function f() external {
            payable(to).transfer(
                amount
            );
        }
        """
        assert "unchecked-transfer" not in _shapes(src)

    def test_multiline_require_wrapped_is_quiet(self):
        # The statement-window consume check must see a `require(` opened on an
        # earlier line of the same statement.
        src = """
        function f() external {
            require(
                IERC20(t).transfer(to, amount),
                "fail"
            );
        }
        """
        assert "unchecked-transfer" not in _shapes(src)

    def test_multiline_assigned_return_is_quiet(self):
        src = """
        function f() external {
            bool ok = IERC20(t).transfer(
                to,
                amount
            );
            require(ok, "f");
        }
        """
        assert "unchecked-transfer" not in _shapes(src)


def test_issue_to_dict_shape():
    issue = find_token_issues([("T.sol", "function f() external { IERC20(t).transfer(a, b); }")])[0]
    assert set(issue.to_dict()) == {"shape", "file", "line", "snippet", "rationale"}
