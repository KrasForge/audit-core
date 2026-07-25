"""Golden fixtures and wiring tests for the restaking / LST-LRT pass (#546)."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from audit_core.cli import main
from audit_core.phases.p3_automated_triage.restaking_scan import (
    find_restaking_issues,
)

# Bad: LST/LRT exchange rate from pooled underlying / total shares, no mitigation.
RATE_BAD = """
contract LRT is IStrategyManager {
    function sharesToUnderlying(uint256 shares) public view returns (uint256) {
        return shares * totalUnderlying() / totalShares();
    }
}
"""

# Good: same rate, but with a virtual-shares donation mitigation.
RATE_GOOD = """
contract LRTSafe is IStrategyManager {
    uint256 constant virtualShares = 1e3;
    function sharesToUnderlying(uint256 shares) public view returns (uint256) {
        return shares * totalUnderlying() / (totalShares() + virtualShares);
    }
}
"""

# Bad: completeQueuedWithdrawal pays out without marking the request processed.
QUEUE_BAD = """
contract Withdrawals is IDelegationManager {
    struct Withdrawal { address staker; uint256 amount; }
    mapping(bytes32 => Withdrawal) public queuedWithdrawals;
    function completeQueuedWithdrawal(bytes32 root) external {
        Withdrawal memory w = queuedWithdrawals[root];
        token.safeTransfer(w.staker, w.amount);
    }
}
"""

# Good: request marked completed and deleted, guarded against replay.
QUEUE_GOOD = """
contract WithdrawalsSafe is IDelegationManager {
    struct Withdrawal { address staker; uint256 amount; }
    mapping(bytes32 => Withdrawal) public queuedWithdrawals;
    mapping(bytes32 => bool) public withdrawalCompleted;
    function completeQueuedWithdrawal(bytes32 root) external {
        require(!withdrawalCompleted[root]);
        Withdrawal memory w = queuedWithdrawals[root];
        withdrawalCompleted[root] = true;
        delete queuedWithdrawals[root];
        token.safeTransfer(w.staker, w.amount);
    }
}
"""

# Bad: slash loss computed by raw division, no explicit rounding.
SLASH_BAD = """
contract Slasher is IStrategyManager {
    mapping(address => uint256) public operatorShares;
    function slash(address operator, uint256 bips) external {
        uint256 loss = operatorShares[operator] * bips / 10000;
        operatorShares[operator] -= loss;
    }
}
"""

# Good: slash uses mulDiv with an explicit rounding direction and socialises.
SLASH_GOOD = """
contract SlasherSafe is IStrategyManager {
    mapping(address => uint256) public operatorShares;
    uint256 public totalUnderlying;
    function slash(address operator, uint256 bips) external {
        uint256 loss = Math.mulDiv(operatorShares[operator], bips, 10000, Math.Rounding.Ceil);
        operatorShares[operator] -= loss;
        totalUnderlying -= loss;
    }
}
"""

# Bad: undelegate converts shares to underlying with a raw division.
DELEGATION_BAD = """
contract Delegation is IDelegationManager {
    mapping(address => uint256) public delegatedShares;
    function undelegate(address staker) external returns (uint256 tokens) {
        uint256 shares = delegatedShares[staker];
        tokens = shares * exchangeRate() / 1e18;
        payable(staker).transfer(tokens);
    }
}
"""

# Good: undelegate uses mulDiv with an explicit rounding direction.
DELEGATION_GOOD = """
contract DelegationSafe is IDelegationManager {
    mapping(address => uint256) public delegatedShares;
    function undelegate(address staker) external returns (uint256 tokens) {
        uint256 shares = delegatedShares[staker];
        tokens = Math.mulDiv(shares, exchangeRate(), 1e18, Math.Rounding.Floor);
    }
}
"""

# Bad: LST collateral valued off a live rate with no depeg guard.
DEPEG_BAD = """
contract LendingWithLST {
    IWstETH wstETH;
    function collateralValue(uint256 amount) public view returns (uint256) {
        return amount * wstETH.stEthPerToken() / 1e18;
    }
}
"""

# Good: rate is bounded by a depeg guard before use.
DEPEG_GOOD = """
contract LendingSafe {
    IWstETH wstETH;
    uint256 minRate;
    uint256 maxRate;
    function collateralValue(uint256 amount) public view returns (uint256) {
        uint256 rate = wstETH.stEthPerToken();
        require(rate >= minRate && rate <= maxRate, "depeg");
        return amount * rate / 1e18;
    }
}
"""

# Bad: completeQueuedWithdrawal decrements a balance but never marks the queue
# record processed — the bare `-=` must not be read as "done". (#1075)
QUEUE_BAD_DECREMENT = """
contract Withdrawals2 is IDelegationManager {
    struct Withdrawal { address staker; uint256 amount; }
    mapping(bytes32 => Withdrawal) public queuedWithdrawals;
    mapping(address => uint256) public totalQueued;
    function completeQueuedWithdrawal(bytes32 root) external {
        Withdrawal memory w = queuedWithdrawals[root];
        totalQueued[w.staker] -= w.amount;
        token.safeTransfer(w.staker, w.amount);
    }
}
"""

# Not a restaking file: out of scope, ignored.
NOT_RESTAKING = """
contract Plain {
    function foo(uint256 a) external returns (uint256) { return a * 2; }
}
"""

# #1893 — false positive: a `slash` whose only `/` is inside a `//` line comment
# (no real division) must NOT be flagged. The old `"/" in body` test fired here.
SLASH_COMMENT_ONLY = """
contract SlasherComment is IStrategyManager {
    mapping(address => uint256) public operatorShares;
    function slash(address operator, uint256 amount) external {
        operatorShares[operator] -= amount; // socialized loss / haircut
    }
}
"""

# #1893 — false positive: an `undelegate` whose only `/` is in a comment.
DELEGATION_COMMENT_ONLY = """
contract DelegationComment is IDelegationManager {
    mapping(address => uint256) public delegatedShares;
    function undelegate(address staker) external {
        // move shares back to the staker w/o touching the rate
        delegatedShares[staker] = 0;
    }
}
"""

# #1893 — real division survives a same-body comment: still flagged.
SLASH_COMMENT_AND_DIVISION = """
contract SlasherBoth is IStrategyManager {
    mapping(address => uint256) public operatorShares;
    function slash(address operator, uint256 bips) external {
        // apply the slashing haircut
        uint256 loss = operatorShares[operator] * bips / 10000;
        operatorShares[operator] -= loss;
    }
}
"""

# #1893 — false negative: exchange rate built from *cached state vars* whose
# names are not the literal totalUnderlying()/totalShares() calls.
RATE_CACHED_STATE = """
contract LRTCached is IStrategyManager {
    uint256 public reserveUnderlying;
    uint256 public issuedShares;
    function exchangeRate() public view returns (uint256) {
        return reserveUnderlying * 1e18 / issuedShares;
    }
}
"""

# #1893 — false negative: a bare `require(rate > 0)` non-zero sanity check is not
# a depeg guard; the finding must still fire.
DEPEG_SPURIOUS_REQUIRE = """
contract LendingSpurious is IStrategyManager {
    IWstETH wstETH;
    function collateralValue(uint256 amount) public view returns (uint256) {
        uint256 rate = wstETH.stEthPerToken();
        require(rate > 0, "zero rate");
        return amount * rate / 1e18;
    }
}
"""

# #1893 — false negative: a stray `peg` token is not a depeg guard.
DEPEG_BARE_PEG = """
contract LendingPeg is IStrategyManager {
    IWstETH wstETH;
    uint256 peg;
    function collateralValue(uint256 amount) public view returns (uint256) {
        return amount * wstETH.getRate() / 1e18;
    }
}
"""

# #2808 — false positive: Lido's `WstETH.sol` is the wrapper that *defines* the
# stETH conversion, not a dependent protocol valuing LST collateral. It reads
# `stETH.getPooledEthByShares(...)` by construction and has no lending surface.
WSTETH_WRAPPER = """
contract WstETH is ERC20Permit {
    IStETH public stETH;
    function wrap(uint256 _stETHAmount) external returns (uint256) {
        require(_stETHAmount > 0, "wstETH: can't wrap zero stETH");
        uint256 wstETHAmount = stETH.getSharesByPooledEth(_stETHAmount);
        _mint(msg.sender, wstETHAmount);
        stETH.transferFrom(msg.sender, address(this), _stETHAmount);
        return wstETHAmount;
    }
    function unwrap(uint256 _wstETHAmount) external returns (uint256) {
        uint256 stETHAmount = stETH.getPooledEthByShares(_wstETHAmount);
        _burn(msg.sender, _wstETHAmount);
        stETH.transfer(msg.sender, stETHAmount);
        return stETHAmount;
    }
    function stEthPerToken() external view returns (uint256) {
        return stETH.getPooledEthByShares(1 ether);
    }
}
"""

# #2808 — a genuine consumer that never uses the word "collateral": a borrow
# market valuing wstETH against debt must still fire.
DEPEG_BORROW_CONTEXT = """
contract BorrowMarket {
    IWstETH wstETH;
    mapping(address => uint256) public debt;
    function borrow(address user, uint256 amount) external {
        debt[user] += amount * wstETH.stEthPerToken() / 1e18;
    }
}
"""

# #2808 — a price-feed adapter publishes the LST rate onward to a lending
# market; that is a valuation context, so the missing guard still fires.
DEPEG_ORACLE_ADAPTER = """
contract WstEthOracle {
    IWstETH wstETH;
    function latestAnswer() external view returns (uint256) {
        return wstETH.stEthPerToken();
    }
}
"""

# #1893 — genuine inline bound guard (no min/maxRate names) still quiets.
DEPEG_INLINE_BOUND = """
contract LendingInlineBound is IStrategyManager {
    IWstETH wstETH;
    uint256 rateFloor;
    uint256 rateCeil;
    function collateralValue(uint256 amount) public view returns (uint256) {
        uint256 rate = wstETH.getRate();
        require(rate >= rateFloor && rate <= rateCeil, "depeg");
        return amount * rate / 1e18;
    }
}
"""


def _shapes(src: str) -> set[str]:
    return {i.shape for i in find_restaking_issues([("R.sol", src)])}


def test_exchange_rate_donation_flagged():
    assert "exchange-rate-donation" in _shapes(RATE_BAD)


def test_exchange_rate_mitigation_quiet():
    assert "exchange-rate-donation" not in _shapes(RATE_GOOD)


def test_withdrawal_queue_accounting_flagged():
    assert "withdrawal-queue-accounting" in _shapes(QUEUE_BAD)


def test_withdrawal_queue_marked_quiet():
    assert _shapes(QUEUE_GOOD) == set()


def test_bare_decrement_not_marked_done():
    # #1075: a `-=` decrement is not a record-specific "done" marker.
    assert "withdrawal-queue-accounting" in _shapes(QUEUE_BAD_DECREMENT)


def test_slashing_accounting_flagged():
    assert "slashing-accounting" in _shapes(SLASH_BAD)


def test_slashing_rounded_quiet():
    assert _shapes(SLASH_GOOD) == set()


def test_delegation_share_math_flagged():
    assert "delegation-share-math" in _shapes(DELEGATION_BAD)


def test_delegation_rounded_quiet():
    assert _shapes(DELEGATION_GOOD) == set()


def test_collateral_depeg_flagged():
    assert "collateral-depeg" in _shapes(DEPEG_BAD)


def test_collateral_depeg_guarded_quiet():
    assert _shapes(DEPEG_GOOD) == set()


def test_non_restaking_ignored():
    assert _shapes(NOT_RESTAKING) == set()


# ── #1893: comment-strip removes the `"/" in body` false positives ────


def test_slash_comment_only_slash_quiet():
    # A `/` living only in a `//` comment is not real division; no fire.
    assert "slashing-accounting" not in _shapes(SLASH_COMMENT_ONLY)


def test_undelegate_comment_only_slash_quiet():
    assert "delegation-share-math" not in _shapes(DELEGATION_COMMENT_ONLY)


def test_slash_real_division_with_comment_still_flagged():
    # Real division must still be caught even alongside an unrelated comment.
    assert "slashing-accounting" in _shapes(SLASH_COMMENT_AND_DIVISION)


# ── #1893: exchange-rate donation catches cached-state-var rates ───────


def test_exchange_rate_cached_state_vars_flagged():
    assert "exchange-rate-donation" in _shapes(RATE_CACHED_STATE)


# ── #1893: depeg guard tightened (fewer false negatives) ──────────────


def test_depeg_spurious_require_not_a_guard():
    assert "collateral-depeg" in _shapes(DEPEG_SPURIOUS_REQUIRE)


def test_depeg_bare_peg_not_a_guard():
    assert "collateral-depeg" in _shapes(DEPEG_BARE_PEG)


def test_depeg_inline_bound_still_quiet():
    assert "collateral-depeg" not in _shapes(DEPEG_INLINE_BOUND)


# ── #2808: collateral-depeg needs a consuming valuation context ────────


def test_lst_wrapper_not_flagged_as_collateral_depeg():
    # Lido's `WstETH.sol` reads `stETH.getPooledEthByShares(...)` because it
    # *defines* the conversion; flagging it for a missing depeg guard sends the
    # auditor to a file where such a guard is neither possible nor meaningful.
    # (#2808)
    assert _shapes(WSTETH_WRAPPER) == set()


def test_depeg_fires_on_borrow_context_without_collateral_word():
    # The context gate must not silence a real consumer: a borrow market that
    # values wstETH against debt is exposed even though it never writes the
    # word "collateral". (#2808)
    assert "collateral-depeg" in _shapes(DEPEG_BORROW_CONTEXT)


def test_depeg_fires_on_price_feed_adapter():
    # An adapter that republishes the LST rate as a price feed is a valuation
    # context, so an unguarded rate there is still reported. (#2808)
    assert "collateral-depeg" in _shapes(DEPEG_ORACLE_ADAPTER)


# ── fingerprint recognition (p1) ──────────────────────────────────────


def test_fingerprint_recognises_restaking_domain():
    from audit_core.phases.p1_fingerprinting.selector_fingerprint import (
        _detect_ercs_in_source,
    )

    assert "Restaking" in _detect_ercs_in_source(QUEUE_BAD)
    assert "Restaking" in _detect_ercs_in_source(RATE_BAD)
    assert "Restaking" not in _detect_ercs_in_source(NOT_RESTAKING)


# ── invariant templates (p5) ──────────────────────────────────────────

RESTAKING_TARGET = """
contract LRTPool {
    function totalShares() public view returns (uint256) { return _s; }
    function totalUnderlying() public view returns (uint256) { return _u; }
    function sharesToUnderlying(uint256 shares) public view returns (uint256) { return shares; }
    function underlyingToShares(uint256 amt) public view returns (uint256) { return amt; }
    function totalQueuedWithdrawals() public view returns (uint256) { return _q; }
    function getRate() public view returns (uint256) { return _r; }
}
"""


def test_restaking_invariant_templates():
    from audit_core.phases.p5_dynamic_analysis.invariant_library import (
        library_invariants,
    )

    invs = library_invariants(RESTAKING_TARGET)
    ids = {i.id for i in invs}
    assert "restaking_shares_underlying_conservation" in ids
    assert "restaking_no_free_unstake" in ids
    assert "restaking_withdrawal_queue_nonneg" in ids
    assert "restaking_exchange_rate_positive" in ids
    for inv in invs:
        assert inv.expression.strip()
        assert "target." in inv.expression


# ── CLI / MCP wiring ──────────────────────────────────────────────────


def _repo(tmp_path: Path) -> Path:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "Withdrawals.sol").write_text(QUEUE_BAD)
    return repo


def test_cli_writes_static_analysis(tmp_path, monkeypatch):
    repo = _repo(tmp_path)
    out = tmp_path / "out"
    monkeypatch.setattr(
        sys, "argv",
        ["audit-core", "restaking-scan", str(repo), "--output-dir", str(out)])
    main()
    sa = json.loads(
        (out / "p3_automated_triage" / "static-analysis.json").read_text())
    run = next(r for r in sa["runs"] if r["tool"] == "restaking-scan")
    assert any(
        f["detector"] == "withdrawal-queue-accounting" for f in run["findings"])


def test_mcp_tool_folds(tmp_path):
    from audit_core.mcp_server import restaking_scan

    repo = _repo(tmp_path)
    out = tmp_path / "out"
    payload = asyncio.run(restaking_scan(str(repo), str(out)))
    assert any(r["tool"] == "restaking-scan" for r in payload["runs"])
