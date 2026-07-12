# Governance checkpoint accounting safety

On-chain voting weight is read from *historical* checkpoints, and two mechanical bugs
in that machinery silently corrupt every vote. A Phase 3 source-level pass
(`checkpoint-scan`), scoped to checkpoint / ERC20Votes-shaped files, folds findings
into triage. It maps to the `governance-attack` bug class and closes taxonomy rows
10.6 and 10.8. (Row 10.7 ve-decay math is left to boundary-fuzz and is out of scope.)

## Detectors

- `checkpoint-binary-search-offbyone` (10.6): a hand-rolled checkpoint binary search
  (`getPastVotes` / `getPriorVotes` / `balanceOfAt` / `_checkpointsLookup`) whose
  boundary comparator or empty-history default diverges from the OZ `Checkpoints`
  upper-lookup reference. Flagged divergences:
  - a non-strict `>=` / `<=` on the checkpoint key where OZ uses a strict `>`, so a
    query landing exactly on a checkpoint block picks the wrong side;
  - `low = mid` that drops the `+ 1` (fails to converge / skips a block);
  - `high = mid + 1` that overshoots the OZ `high = mid`;
  - a `ckpts[high - 1]` return with no `high == 0` / length guard (empty-history
    underflow / wrong slot).
  Any of these reads voting power from the wrong block at a checkpoint boundary.
- `delegation-not-moved-on-transfer` (10.8): an ERC20Votes-style token that overrides
  `_afterTokenTransfer` / `_update` for its own accounting but never calls
  `_moveVotingPower` / `_moveDelegateVotes` (nor `_transferVotingUnits`), **or** that
  defines delegation and checkpoint machinery yet has no move-on-transfer hook at all.
  Transferring the underlying token then leaves the delegatee's checkpoint stale or
  double-counted.

## Why it matters

A checkpoint off-by-one lets an attacker read voting power from a block where their
balance was different, and a delegation checkpoint that isn't moved on transfer lets
the same tokens vote twice (old delegatee keeps the weight, new holder gains it too)
or lets a seller retain governance power they've already sold. Both are silent: the
happy-path unit tests pass because the boundary / transfer case is never exercised.

## Safe patterns

- Mirror the OZ `Checkpoints` upper-lookup exactly: strict `>` at the boundary,
  `low = mid + 1`, `high = mid`, and a `high == 0 ? 0 : ckpts[high - 1]` empty guard —
  or just use the library and don't hand-roll the search.
- In an ERC20Votes-style token, move the delegated voting power on **every** balance
  change: call `_moveVotingPower` / `_transferVotingUnits` from the `_afterTokenTransfer`
  / `_update` hook (mint, burn, and transfer), exactly as OZ `ERC20Votes` does.

## Command

`audit-core checkpoint-scan <repo>` (MCP `checkpoint_scan`); part of `scan-all`.
