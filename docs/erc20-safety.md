# ERC20 return-value safety pass

The ERC20 standard declares `transfer`, `transferFrom` and `approve` as returning
a `bool`, but real tokens disagree on how they signal failure: some revert, some
return `false`, and a few (famously USDT) return nothing at all. Code that ignores
the return value trusts a token that may have quietly done nothing. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `unchecked-erc20-transfer`: a bare statement-position `token.transfer(to,
  amount)` (two arguments) or `token.transferFrom(from, to, amount)` (three
  arguments) whose boolean return value is discarded. Wrapping the call in
  `require(...)`, assigning the result (`bool ok = token.transfer(...)`), or
  returning it is quiet, and so is `SafeERC20`'s `safeTransfer` (a different
  method name).
- `unchecked-erc20-approve`: the same discarded return on a bare
  `token.approve(spender, amount)`.

An ETH send (`payable(to).transfer(amount)`, or a one-argument
`recipient.transfer(amount)`) is not an ERC20 transfer and is not flagged: only
the two-argument `transfer` and three-argument `transferFrom` shapes match.

## Why it matters

A token that returns `false` instead of reverting turns an unchecked transfer
into a silent no-op: the caller credits a deposit, releases collateral, or marks
an invoice paid while no tokens actually moved. The same discarded return on
`approve` can leave an allowance unset, so a later `transferFrom` reverts or a
downstream integration stalls. These are among the most frequently reported real
findings precisely because the happy path looks correct in testing against a
standard token.

## Safe patterns

- Route ERC20 movements through OpenZeppelin's `SafeERC20`
  (`safeTransfer`, `safeTransferFrom`, `forceApprove`), which checks both the
  revert and the boolean-return failure modes.
- If not using a library, wrap the call: `require(token.transfer(to, amount),
  "transfer failed")`.
- For `approve`, prefer `forceApprove` (or a zero-then-set sequence) so tokens
  that require the allowance to be reset first are handled.

## Commands

| Command | Purpose |
|---|---|
| `audit-core erc20-scan <repo>` | Fold ERC20 return-value findings into `static-analysis.json`. |
| MCP `erc20_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `erc20-safety`: `unchecked-erc20-transfer` at
medium severity and medium confidence, `unchecked-erc20-approve` at low severity
and medium confidence, appended as an `erc20-scan` run so they flow through the
triage and severity pipeline.

## Testing

Golden fixtures cover an unchecked `transfer`, an unchecked `transferFrom`, an
unchecked `approve`, a `require`-wrapped transfer (quiet), an assigned-result
transfer (quiet), a `SafeERC20` call (quiet), and both ETH-send forms (quiet).
The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It keys on the call being the first token
of its statement, so an unchecked call embedded in a more complex expression (for
example a ternary or a comma-position side effect) is not matched, and a token
whose interface names the method something other than `transfer` / `transferFrom`
/ `approve` is out of scope. It does not attempt to prove the receiver is an ERC20
token, so a bespoke two-argument `transfer` on a non-token contract would be
reported; confidence is set to medium to reflect this.
