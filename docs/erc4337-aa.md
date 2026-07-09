# ERC-4337 account-abstraction depth

ERC-4337 smart accounts and paymasters run under an `EntryPoint` singleton that
splits every user-op into a validation and an execution phase, with off-chain
simulation rules (ERC-7562) bounding what validation may touch. A Phase 3
source-level pass, scoped to 4337 files (those referencing `EntryPoint`,
`UserOperation`, `validateUserOp`, `IPaymaster`, or `IAccount`), folds findings
into triage. It is the deeper companion to the lightweight `erc_compliance`
`_check_erc4337_validation` check, which is left untouched.

## Detectors

- `missing-entrypoint-check`: an account/paymaster entry point (`validateUserOp`,
  `validatePaymasterUserOp`, `execute`, `postOp`) that does not restrict the
  caller to the EntryPoint (`_requireFromEntryPoint` / `msg.sender == entryPoint`).
  A direct caller can bypass validation, drain the account, or spend the
  paymaster's deposit.
- `paymaster-drain`: a `validatePaymasterUserOp` that sponsors unconditionally —
  no spend limit, allowlist, or sponsorship check — letting any user drain the
  paymaster's EntryPoint deposit and stake.
- `validation-storage-access`: validation code that reads banned environment
  state (`block.timestamp`, `block.number`, `blockhash`, `gasleft`). ERC-7562
  bans these in the validation phase, so bundlers throttle or drop the op.
- `initcode-frontrun`: an account factory whose CREATE2 salt is not bound to a
  validated signature, so the counterfactual address can be squatted or the
  initCode front-run.
- `aggregator-unchecked`: a `validateUserOp` that returns / uses a signature
  aggregator without validating the signature.

## Why it matters

The validation/execution split only holds if the EntryPoint is the sole caller of
the privileged entry points; without that check the whole model collapses.
Paymasters hold real ETH at stake, so an unconditional sponsor is a direct drain,
and validation-rule violations get an account or paymaster throttled or banned by
bundlers even when the logic is otherwise correct.

## Safe patterns

- Gate every entry point with `_requireFromEntryPoint`.
- Bound paymaster sponsorship with an allowlist and a per-op cost limit.
- Keep validation free of block/time/gas opcodes and external SLOADs.
- Bind factory salts and counterfactual addresses to a signature.

## Commands

| Command | Purpose |
|---|---|
| `audit-core aa-scan <repo>` | Fold AA findings into `static-analysis.json`. |
| MCP `aa_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `erc4337-aa`, appended as an `aa-scan` run.
`missing-entrypoint-check` and `paymaster-drain` are high severity; the rest
medium.

## Limitations

Heuristic and source-level. Storage-access-rule coverage is limited to banned
globals, not the full ERC-7562 SLOAD/opcode set; aggregator and initCode checks
are structural. Triage confirms exploitability.
