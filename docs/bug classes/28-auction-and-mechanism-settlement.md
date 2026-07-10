# 28. Auction & Mechanism Settlement

Canonical bug class IDs: `auction-settlement`, `mechanism-settlement`

On-chain auctions and settlement mechanisms (Dutch, English, sealed-bid /
commit-reveal, and batch / uniform-price) carry accounting and finalization bugs
unique to them. This is the *code-correctness* class — the mechanism is specified and
the code implements it wrong — distinct from the auction / mechanism *gaming* row
(22.9, an incentive failure), mirroring how liquidation (24) and perps (25) split code
correctness from the economic class (22). This class is backed by the Phase-4
[auction / mechanism-settlement review](../4.%20manual-review/4C/4.28%20auction%20and%20mechanism-settlement%20review.md)
lane (4.28) and the `accounting` / `rounding-scan` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 28.1 | Dutch-auction price-decay math | A descending-price auction computes the current price from a start / end price over an elapsed-time (or elapsed-block) ratio; wrong rounding, integer truncation, a decay that continues past `endTime`, or a `block.timestamp` step that lets a buyer snipe a stale price → the item clears above or below the intended curve (cross-ref Seaport ascending / descending amount math) | ✅ | Review `4.28`; `rounding-scan` (cross-ref 5.4) |
| 28.2 | English-auction outbid & bond refund | An ascending auction refunds the previous top bid via a *push* transfer that can revert (a contract bidder or a blocklist token bricks the auction — use pull-over-push, cross-ref 8.2 / 6.8), doesn't return the outbid bond, or the minimum-increment check is bypassable → the auction stalls or a bid under-pays | ✅ | Review `4.28`; `dos-griefing` (cross-ref 8.2) |
| 28.3 | Sealed-bid / commit-reveal settlement | A commit-reveal auction mis-handles unrevealed bids (deposit not slashed or wrongly refunded), depends on reveal order, or lets a bidder selectively withhold a losing reveal → the winner or clearing price is gamed, or an honest bidder's deposit is stuck (cross-ref 15.2 commit-reveal) | ✅ | Review `4.28` (cross-ref 15.2) |
| 28.4 | Batch / uniform clearing-price | A batch auction computing a single uniform clearing price mis-sorts bids, mis-identifies the marginal clearing order or its partial fill, or mis-pro-rates an over-subscribed clearing tranche → wrong clearing price, over- or under-allocation, or leftover unsold reserve | ✅ | Review `4.28`; `accounting` (cross-ref class 3) |
| 28.5 | Refund & proceeds accounting | Losing-bidder refunds, a winner's over-payment refund, and seller proceeds are mis-accounted — a losing bid can't be withdrawn, a refund is double-paid, or the contract over-collects and retains dust → funds stuck or leaked | ✅ | Review `4.28`; `accounting` (cross-ref 14.2) |
| 28.6 | Anti-sniping extension & finalization | The soft-close / anti-sniping extension is mis-implemented (never triggers, or extends forever as a grief), a hard block-boundary end lets a last-block snipe, or `finalize` / `settle` is callable twice or before the end → double settlement or a manipulated close | ✅ | Review `4.28`; business-logic `4.15` (cross-ref 5.6) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.28 review lane plus the `accounting` /
`rounding-scan` categories. Auction settlement is protocol-specific mechanism logic,
so the lane is manual-but-structured.

**28.1 — Decay math:** Re-derive the price-at-`t` formula and confirm rounding
direction, the `t == 0` / `t >= duration` bounds (no decay past the end), and that the
price can't be sniped at a stale block timestamp.

**28.2 / 28.5 — Refunds:** Every outbid / losing bidder must be repaid via pull, not a
push that a reverting recipient (contract bidder, blocklist token) can brick (8.2 /
6.8). Confirm refunds, winner over-payment, and seller proceeds reconcile exactly with
what was bid — no double-refund, no retained dust, no over-collection.

**28.3 — Commit-reveal:** Confirm unrevealed deposits are handled deterministically
(slashed or refunded per spec), the outcome is independent of reveal order, and no
bidder can selectively withhold a losing reveal to change the result (15.2).

**28.4 — Clearing price:** Walk the sort, the marginal-order partial fill, and the
pro-rata of an over-subscribed tranche; a uniform-price auction pays every winner the
same clearing price and fully allocates the supply.

**28.6 — Finalization:** Confirm the anti-sniping extension triggers exactly when
intended and terminates, that a hard end can't be sniped in the last block (5.6), and
that `finalize` / `settle` is idempotent and gated on the auction having ended.
