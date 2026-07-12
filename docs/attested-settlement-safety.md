# Off-chain-attested reward settlement safety

Rewards accrued off-chain (points, staking yield, airdrop allocations) are commonly
settled on-chain by committing an off-chain-computed balance sheet as a Merkle root
and letting each earner `claim` against a proof. That settlement surface has
code-correctness failure modes distinct from the points-farming *incentive* side
(taxonomy 22.10, which stays manual review) and from generic Merkle-proof handling
(row 9.8, proof-domain collisions). A Phase 3 source-level pass
(`attested-settlement-scan`), scoped to the attested-settlement / Merkle-distributor
surface, folds findings into triage. It maps to the `reward-accounting` / `replay`
bug classes and closes taxonomy row 23.8.

## Detectors

- `attested-root-swappable-no-timelock`: a `setMerkleRoot` / `updateRoot`-shaped
  function that swaps the *live* settlement root with no timelock / delay / two-step
  staging in its body. Whoever can reach the setter retroactively dilutes or redirects
  already-accrued balances — a claim owed X against root R1 is silently owed 0 (or
  reassigned) the instant R2 lands. Quiet when the swap is staged behind a delay
  (`pendingRoot` + `block.timestamp` activation).
- `attested-claim-redirect`: a `claim(account, amount, proof)` that verifies the proof
  over `account` but pays `msg.sender` or a caller-supplied `to` / `recipient` instead
  of that proof-committed earner. Anyone can relay a valid proof and divert the payout
  (claim-on-behalf redirection). Quiet when the payout targets the committed `account`.
- `attested-claim-replayable-nullifier`: a claim that marks the leaf spent by `(index)`
  alone — not scoped to the root — while the settlement root is mutable. After a root
  update the same index claims again (replay across roots). Quiet when the nullifier is
  keyed by `(root, index)` / `(account, root)` (a nested `claimed[root][index]` mapping),
  which a root update resets.
- `attested-sweep-no-deadline`: an unclaimed-funds sweep (`sweep` / `recoverUnclaimed` /
  `withdrawUnclaimed` / `reclaim`) that transfers funds out with no grace period /
  deadline gate, so it can seize a still-valid, not-yet-submitted claim (late-claimer
  rug). Quiet when the sweep requires the claim window to have closed
  (`block.timestamp > deadline`).

## Why it matters

Every one of these fires *only* on the attested-settlement / Merkle-distributor surface,
and a correctly-built distributor — timelocked root, earner-bound payout, root-scoped
nullifier, deadline-gated sweep — stays silent. Cross-reference the merged Merkle
detector (9.8) for proof-domain issues (ambiguous `abi.encodePacked` leaves, second
preimage).
