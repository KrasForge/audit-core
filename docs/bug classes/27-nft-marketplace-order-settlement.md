# 27. NFT Marketplace / Order Settlement

Canonical bug class IDs: `nft-marketplace`, `order-settlement`

NFT marketplaces and order-settlement engines (Seaport, Blur, Wyvern, LooksRare,
Reservoir, and their forks) settle a *signed off-chain order* against on-chain
transfers. Their bugs live in order authentication, consideration matching, approval
scope, and the fee / royalty path — not in the ERC-721/1155 token itself (callback
reentrancy is 1.7; ERC-2981 / ERC-4907 metadata is 6.18 / 6.19). This class is backed
by the Phase-4 [NFT-marketplace / order-settlement review](../4.%20manual-review/4C/4.27%20nft%20marketplace%20and%20order-settlement%20review.md)
lane (4.27) and the `token` / `signature` categories.

| # | Bug Class | Description | Status | Pipeline Reference |
|---|---|---|---|---|
| 27.1 | Order signature replay / stale fill | A marketplace order is a signed off-chain message; the order hash isn't bound to a consumed nonce or a cancellation registry, a partially-fillable order doesn't track the filled fraction, or `cancel` / `incrementCounter` doesn't actually invalidate outstanding signatures → the same order fills more than intended, or a cancelled / expired order still settles | ✅ | Review `4.27`; `signature` category (cross-ref 9.1) |
| 27.2 | Royalty / fee stripping | A sale routes through a path that skips the royalty / marketplace-fee hook (ERC-2981 is advisory metadata, 6.18), a zone / conduit / validator meant to enforce fees is bypassable, or the fee is computed on a manipulable price → creators / protocol lose fees, or fee accounting under- or over-charges | ✅ | Review `4.27` (cross-ref 6.18) |
| 27.3 | Approval-scope / conduit abuse | A `setApprovalForAll` to the marketplace (or a Seaport conduit channel) is over-broad or left standing after a delisting; a malicious order, zone, or conduit moves an NFT the owner didn't intend, or a token approved for one listing is swept via another | ✅ | Review `4.27`; authorization review `4.3` |
| 27.4 | Consideration / criteria-order mismatch | The matched consideration (payment recipients, amounts, items) isn't fully validated against the offer — a criteria / trait-based (collection) order accepts an item outside its Merkle criteria, the consideration is under-paid or mis-routed, or native-ETH vs WETH is confused → the seller is under-paid or the wrong item transfers | ✅ | Review `4.27`; crypto-primitives `4.19` (criteria Merkle proof, 9.8) |
| 27.5 | On-chain metadata / tokenURI injection | A fully-on-chain NFT builds `tokenURI` SVG / JSON from unsanitized user input (name, attributes) → `data:` / HTML / script injection rendered by marketplaces and wallets; or a `tokenURI` that reverts or returns unbounded data griefs indexers and any on-chain consumer (return-bomb cousin, 8.3) | ✅ | Review `4.27` (cross-ref 8.3, 15) |
| 27.6 | ERC-721A / lazy batch-mint accounting | ERC-721A-style lazy batch minting (ownership derived by scanning from `_startTokenId`) mishandles the start id, burned-token ownership resolution, or the per-address / per-tx mint cap → a mint that exceeds the cap, a wrong `ownerOf` after burns, or an unbounded ownership scan that DoSes a transfer | ✅ | Review `4.27`; `dos-griefing` (cross-ref 8.1) |

## Detection Approach for Gaps

No open detection gaps — every row rides the 4.27 review lane plus the `token` /
`signature` categories. NFT-marketplace correctness is protocol-specific settlement
logic, so the lane is manual-but-structured.

**27.1 — Order authentication (most findings live here):** Reconstruct the order
hash off the signed struct and confirm it binds a consumed nonce / per-maker counter,
honours the cancellation registry and the start/end time window, and that a
partially-fillable order tracks the filled fraction so it can't over-fill. A
`cancel` / `incrementCounter` that doesn't actually invalidate outstanding signatures
is a live-order bug.

**27.2 — Fees & royalties:** ERC-2981 `royaltyInfo` is advisory (6.18) — enforcement
lives in the marketplace. Confirm every settlement path routes through the fee /
royalty hook (no zone / conduit / "basic order" shortcut skips it) and that the fee
basis isn't a manipulable price.

**27.3 — Approval scope:** Treat a marketplace `setApprovalForAll` and each Seaport
conduit channel as a standing power. Enumerate what a stale approval or an
attacker-registered conduit channel can move, and confirm a delisting / cancellation
actually removes the exposure.

**27.4 — Consideration matching:** Walk every order type (basic, standard, criteria,
advanced, restricted). Confirm each offered and considered item, recipient, and
amount is validated against the signed offer; a criteria (trait / collection) order
must verify the item against its Merkle root (9.8), and native-ETH vs WETH must not
be confused.

**27.5 — On-chain metadata:** For a fully-on-chain `tokenURI`, sanitize or reject
untrusted input (name, attributes) before embedding it in SVG / JSON / `data:` output,
and bound the returned size so a reverting or unbounded `tokenURI` can't grief indexers
or an on-chain consumer (8.3).

**27.6 — Lazy batch mint:** Boundary-test ERC-721A-style ownership resolution across
`_startTokenId`, burned tokens, and the per-address / per-tx cap; a wrong `ownerOf`
after burns or an unbounded ownership scan is the recurring failure.
