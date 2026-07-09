# ERC-7540 async-vault safety

ERC-7540 extends the ERC-4626 tokenised vault with an asynchronous
request/fulfil/claim lifecycle: a user calls `requestDeposit` / `requestRedeem`,
an operator later fulfils the request, and the user finally claims via `deposit`
/ `redeem`. That split introduces a bug class the synchronous ERC-4626 vault does
not have. A Phase 3 source-level pass, scoped to ERC-7540-like files, folds
findings into triage. It is separate from and does not touch the ERC-4626
`vault-scan` pass.

## Detectors

- `double-claim`: a claim path (`deposit` / `mint` / `redeem` / `withdraw`) that
  pays out from a `claimableDepositRequest` / `claimableRedeemRequest` balance but
  never zeroes or decrements it, so the same fulfilled request can be claimed
  repeatedly.
- `unauthorized-controller`: a `requestRedeem` / `requestDeposit` / claim function
  that acts on a `controller` / `owner` operand without checking the caller is
  that owner or an approved operator (`isOperator`).
- `pending-claimable-accounting`: a fulfil/claim path that moves value into
  `claimable` without decrementing the corresponding `pending` amount, so pending
  and claimable double-count the same request.
- `price-at-claim`: a claim that converts the request at the *live* rate
  (`convertToShares` / `totalAssets`) instead of a rate fixed at request time,
  opening a manipulation window between request and claim.

## Why it matters

Because value moves through distinct pending and claimable buckets over time, an
accounting slip — not resetting a claimed balance, not decrementing pending, or
re-pricing at claim time — lets a user extract more than they deposited. The
operator/controller model also delegates requests to third parties, so a missing
authorization check lets anyone act on another account's position.

## Safe patterns

- Zero the claimed request balance before (or atomically with) paying out.
- Check `msg.sender == controller || isOperator[controller][msg.sender]` on every
  request and claim.
- Fix the conversion rate when the request is made and store it per request.

## Commands

| Command | Purpose |
|---|---|
| `audit-core async-vault-scan <repo>` | Fold async-vault findings into `static-analysis.json`. |
| MCP `async_vault_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `erc7540-async-vault`, appended as an
`async-vault-scan` run. `double-claim` and `unauthorized-controller` are high
severity; the rest medium.

## Limitations

Heuristic and source-level. It inspects claim/request functions by name and looks
for reset/authorization/pricing markers in their bodies, so a reset performed in a
helper they call may still be reported. Triage confirms exploitability.
