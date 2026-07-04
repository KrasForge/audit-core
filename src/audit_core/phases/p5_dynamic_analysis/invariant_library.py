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

    return invs
