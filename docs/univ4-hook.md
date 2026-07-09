# Uniswap V4 / singleton-AMM hook safety

Uniswap V4 replaces per-pair pool contracts with a single `PoolManager` and lets
each pool attach *hooks* — contracts the manager calls back around swap and
liquidity operations — under a *flash-accounting* model where every currency
delta opened during an `unlock` must net to zero before it returns. A Phase 3
source-level pass, scoped to V4-hook files (those referencing `IHooks`,
`BaseHook`, `unlockCallback`, `beforeSwap`, or `getHookPermissions`), folds its
findings into the triage flow.

## Detectors

- `callback-auth`: an `unlockCallback` / `lockAcquired` whose body does not check
  `msg.sender == poolManager` (or an `onlyPoolManager` modifier). The unlock
  callback drives pool accounting; if any caller can invoke it, they can settle
  arbitrary deltas.
- `unsettled-delta`: a callback that opens a currency delta (`swap`,
  `modifyLiquidity`, `donate`) but never calls `settle` / `take` / `sync` /
  `clear`. Flash accounting requires deltas to net to zero, so the operation
  reverts or leaves value stranded.
- `permission-mismatch`: `getHookPermissions` declares a flag (`beforeSwap: true`
  …) with no matching hook function. The permission bits are encoded in the hook
  address, so a mismatch means the address is invalid or the callback reverts.
- `hook-reentrancy`: a hook (`beforeSwap`, `afterAddLiquidity`, …) that re-enters
  the `PoolManager` (`swap` / `modifyLiquidity`) while the manager is mid-operation.
- `return-delta-unchecked`: a return-delta hook (`BeforeSwapDelta` /
  `afterSwapReturnDelta`) with no access control, letting a direct caller steer
  the accounting delta.

## Why it matters

The singleton design concentrates every pool's balances in one contract, and the
hook is trusted to keep accounting honest. A callback that anyone can call, a
delta that is never settled, or a hook that re-enters the manager can all move
value out of the pool or corrupt other pools' deltas within the same unlock.

## Safe patterns

- Restrict `unlockCallback` to the `PoolManager` and settle every opened delta.
- Make the declared `getHookPermissions` exactly match the implemented callbacks
  and the flag bits mined into the hook address.
- Treat return-delta hooks as privileged and reject direct callers.

## Commands

| Command | Purpose |
|---|---|
| `audit-core hook-scan <repo>` | Fold hook findings into `static-analysis.json`. |
| MCP `hook_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `univ4-hook`, appended as a `hook-scan` run.
`callback-auth`, `unsettled-delta`, and `hook-reentrancy` are high severity; the
rest medium.

## Limitations

Heuristic and source-level: it recognises the common manager-guard and settlement
markers, so an unusual custom guard may still be reported. Cross-file hook
composition and the exact permission-bit-to-address computation are not modelled;
triage confirms exploitability.
