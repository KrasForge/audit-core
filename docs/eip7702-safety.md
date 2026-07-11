# EIP-7702 delegated-EOA safety

EIP-7702 lets an externally-owned account install code — a delegation to a
contract — while keeping its address and nonce. That invalidates long-standing
"is this an EOA?" assumptions and introduces delegation-lifecycle hazards. A
Phase 3 source-level pass, scoped to files that reference 7702 delegation or
contain the classic EOA-detection idioms, folds findings into triage.

## Detectors

- `broken-eoa-check`: one of the classic is-EOA idioms — `tx.origin == msg.sender`,
  `extcodesize(a)`, `a.code.length == 0`, or `isContract(a)`. A 7702 account has
  code yet still acts as a direct caller, so none of these prove the caller is a
  plain EOA, and such accounts can re-enter or make arbitrary calls.
- `unprotected-delegation-init`: an `initialize` / `setup` function in a
  delegation-related contract with no caller check. After an EOA delegates, an
  attacker can front-run the owner and seize the account by calling the initialiser.
- `redelegation-storage-collision`: a delegation target that writes fixed
  (non-namespaced) storage slots. Re-delegating the EOA to a different
  implementation reuses the same slots, so leftover state collides — ERC-7201
  namespaced storage avoids this.
- `erc7914-standing-native-allowance`: a `transferFromNative` (ERC-7914) that
  pulls native ETH from a 7702-delegated EOA without decrementing a per-spender
  native allowance. A standing / unbounded allowance lets the spender drain the
  account's entire ETH balance across calls; decrement and bound the allowance.

## Why it matters

Contracts have used EOA checks for years to block flash-loan / contract callers or
to gate "human-only" flows. Under 7702 those checks silently stop working, and a
delegated account can re-enter code that assumed EOAs could not. The shared
storage of a delegation target is a second footgun: two implementations that both
use slot 0 corrupt each other across a re-delegation.

## Safe patterns

- Do not rely on code-presence to authorise; use explicit allowlists / signatures.
- Guard delegated-account initialisers with a caller or signature check.
- Use ERC-7201 namespaced storage in any contract meant to be a 7702 delegate.

## Commands

| Command | Purpose |
|---|---|
| `audit-core eip7702-scan <repo>` | Fold 7702 findings into `static-analysis.json`. |
| MCP `eip7702_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `eip7702`, appended as an `eip7702-scan` run.
`unprotected-delegation-init` and `erc7914-standing-native-allowance` are high
severity; the EOA-check and storage-collision findings medium.

## Limitations

Heuristic. The `broken-eoa-check` detector reports the idioms wherever they appear
— some uses are benign — so confidence is medium. Storage-collision detection is
structural and cannot see cross-contract namespacing; triage confirms impact.
