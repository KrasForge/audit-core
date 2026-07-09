"""Phase 5 - Protocol-type invariant library.

A small library of machine-checkable invariant templates keyed by protocol type,
so ``gen-invariants`` emits real fuzzable assertions (ERC20 supply conservation,
ERC4626 share solvency, AMM constant-product, lending solvency) instead of
review-me stubs. Each template is gated on the getters actually present in the
target's source so the emitted Solidity expression compiles and runs under the
fuzzer.
"""

from __future__ import annotations

import re

from audit_core.phases.p5_dynamic_analysis.invariant_harness import Invariant


def _has(source: str, name: str) -> bool:
    """True when an identifier appears in the source (a getter the target has)."""
    return re.search(rf"\b{re.escape(name)}\b", source) is not None


def _is_erc4626(s: str) -> bool:
    return _has(s, "ERC4626") or _has(s, "convertToAssets") or _has(s, "convertToShares")


def _is_erc20(s: str) -> bool:
    return _has(s, "ERC20") or (_has(s, "totalSupply") and _has(s, "balanceOf"))


def _is_amm(s: str) -> bool:
    return _has(s, "reserve0") and _has(s, "reserve1") and _has(s, "kLast")


def _is_lending(s: str) -> bool:
    return (_has(s, "totalBorrows") or _has(s, "totalBorrow")) and (
        _has(s, "totalSupply") or _has(s, "getCash"))


def _is_restaking(s: str) -> bool:
    # A restaking / LST-LRT target, recognised by a restaking-specific getter
    # (not the generic totalSupply/totalAssets shared with vaults and tokens).
    return (_has(s, "sharesToUnderlying") or _has(s, "underlyingToShares")
            or _has(s, "totalUnderlying") or _has(s, "totalPooledEther")
            or _has(s, "getPooledEthByShares") or _has(s, "operatorShares")
            or _has(s, "delegatedShares"))


def _first_present(s: str, names: tuple[str, ...]) -> str | None:
    for n in names:
        if _has(s, n):
            return n
    return None


def library_invariants(source_text: str, instance: str = "target") -> list[Invariant]:
    """Return protocol-type invariant templates for a target's source.

    Detection is by the getters present in *source_text*, so every emitted
    expression references a getter the target actually exposes and the generated
    suite compiles. A vault (which is also an ERC20) yields both the ERC4626 and
    the ERC20 invariants.
    """
    t = instance
    invs: list[Invariant] = []
    is_4626 = _is_erc4626(source_text)

    if is_4626:
        invs.append(Invariant(
            "erc4626_share_solvency",
            f"{t}.convertToAssets({t}.totalSupply()) <= {t}.totalAssets()",
            "total shares are worth no more assets than the vault holds"))
        invs.append(Invariant(
            "erc4626_no_free_value",
            f"{t}.convertToShares({t}.convertToAssets(1e18)) <= 1e18",
            "an assets to shares to assets round trip does not create value"))

    # A vault is also an ERC20, so its share token honours the supply bound.
    if is_4626 or _is_erc20(source_text):
        invs.append(Invariant(
            "erc20_balance_within_supply",
            f"{t}.balanceOf(address(this)) <= {t}.totalSupply()",
            "no single balance exceeds total supply"))

    if _is_amm(source_text):
        invs.append(Invariant(
            "amm_constant_product",
            f"{t}.reserve0() * {t}.reserve1() >= {t}.kLast()",
            "the constant product does not fall below the last checkpoint "
            "(fees only grow it)"))

    if _is_lending(source_text):
        supply = "totalSupply" if _has(source_text, "totalSupply") else "getCash"
        borrows = "totalBorrows" if _has(source_text, "totalBorrows") else "totalBorrow"
        invs.append(Invariant(
            "lending_borrows_le_supply",
            f"{t}.{borrows}() <= {t}.{supply}()",
            "outstanding borrows do not exceed the supplied principal"))

    if _is_restaking(source_text):
        underlying = _first_present(
            source_text, ("totalUnderlying", "totalAssets", "totalPooledEther"))
        shares = _first_present(source_text, ("totalShares", "totalSupply"))

        # Total shares are worth no more underlying than the pool actually holds.
        if _has(source_text, "sharesToUnderlying") and shares and underlying:
            invs.append(Invariant(
                "restaking_shares_underlying_conservation",
                f"{t}.sharesToUnderlying({t}.{shares}()) <= {t}.{underlying}()",
                "total shares are redeemable for no more underlying than the "
                "restaking pool holds (share/underlying conservation)"))

        # An underlying -> shares -> underlying round trip creates no value.
        if _has(source_text, "sharesToUnderlying") and _has(source_text, "underlyingToShares"):
            invs.append(Invariant(
                "restaking_no_free_unstake",
                f"{t}.underlyingToShares({t}.sharesToUnderlying(1e18)) <= 1e18",
                "an unstake round trip mints no free shares, so a staker cannot "
                "unstake for more than they staked"))

        # The withdrawal queue never claims more than the pool holds.
        queue = _first_present(
            source_text,
            ("totalQueuedWithdrawals", "totalQueuedShares", "queuedShares",
             "totalPendingWithdrawals"))
        if queue and underlying:
            invs.append(Invariant(
                "restaking_withdrawal_queue_nonneg",
                f"{t}.{queue}() <= {t}.{underlying}()",
                "outstanding queued withdrawals never exceed the pooled "
                "underlying (the withdrawal queue stays solvent and non-negative)"))

        # The exchange rate never collapses to zero while value is staked,
        # a proxy for rate monotonicity outside of a slashing event.
        rate = _first_present(
            source_text, ("getRate", "exchangeRate", "getExchangeRate",
                          "pricePerShare", "stEthPerToken"))
        if rate:
            invs.append(Invariant(
                "restaking_exchange_rate_positive",
                f"{t}.{rate}() > 0",
                "the restaking exchange rate never collapses to zero (a rounding "
                "or slashing-accounting bug that zeroes the rate is caught); "
                "outside a slashing event the rate is monotonic"))

    return invs
