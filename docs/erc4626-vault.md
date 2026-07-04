# ERC4626 vault-safety pass

Tokenised vaults concentrate value and share a small set of well-known bugs. A
Phase 3 source-level pass, scoped to ERC4626-like files (those referencing
`ERC4626`, or `totalAssets` together with `convertTo...`), that folds findings
into the triage flow.

## Detectors

- `inflation-attack`: a share price computed from `totalSupply()` over
  `totalAssets()` (raw division or `mulDiv`) with no donation mitigation in the
  file (no virtual shares / decimals offset, dead-shares mint, or
  minimum-liquidity marker). Into an empty vault the first depositor mints one
  wei-share, then transfers assets directly to the vault, inflating the price so
  that later deposits round down to zero shares and are captured.
- `preview-rounding`: a `previewMint` or `previewWithdraw` whose body divides
  with no round-up helper (`mulDivUp`, `ceilDiv`, `Rounding.Up`, `Rounding.Ceil`,
  or the `+ denominator - 1` idiom). ERC4626 requires mint and withdraw previews
  to round in the vault's favour; rounding down lets a caller mint shares or
  withdraw assets slightly cheaply, draining the vault over many calls.

## Why it matters

The inflation (first-depositor) attack has drained real vaults: because share
issuance divides by `totalAssets`, an attacker who donates assets outside a
deposit moves the denominator without minting shares, so a subsequent honest
deposit receives fewer shares than it paid for. Rounding the wrong direction is
subtler but compounds: each mint or withdraw that rounds toward the user leaks a
small amount, and an attacker can repeat it until the leak is material.

## Safe patterns

- Use virtual shares and virtual assets (OpenZeppelin ERC4626's default decimals
  offset) so an empty vault cannot be price-manipulated, or seed the vault with a
  dead deposit at deployment so `totalSupply` is never zero.
- Round every conversion in the vault's favour: `previewDeposit` /
  `convertToShares` round down, `previewMint` / `previewWithdraw` round up. Use a
  `mulDiv` with an explicit rounding direction rather than bare integer division.

## Commands

| Command | Purpose |
|---|---|
| `audit-core vault-scan <repo>` | Fold vault findings into `static-analysis.json`. |
| MCP `vault_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `erc4626-vault`: `inflation-attack` high severity
with medium confidence, `preview-rounding` medium severity with low confidence,
appended as a `vault-scan` run so they flow through the triage and severity
pipeline.

## Testing

Golden fixtures cover the inflation share math, a decimals-offset-mitigated
vault, a round-down `previewMint`, a `mulDivUp` preview, and a non-vault contract
that is ignored. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It recognises the common mitigation
markers, so an unusual custom mitigation may still be reported, and it only
inspects `previewMint` / `previewWithdraw` by name, so a rounding bug in a helper
they call is not tracked. Deposit/withdraw hook reentrancy and fee-on-transfer in
the deposit path are covered by the reentrancy and token passes. Triage confirms
exploitability.
