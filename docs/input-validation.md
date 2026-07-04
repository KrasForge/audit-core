# Input-validation pass

Two omissions show up again and again: an address argument stored without a
zero-check, and an infinite token approval. A Phase 3 source-level pass that folds
findings into the triage flow.

## Detectors

- `missing-zero-address-check`: a reachable setter-like function (name starting
  `set` / `update` / `change` / `initialize` / `configure` / `register` / `add`)
  or a constructor that takes an `address` parameter but has no `address(0)`
  guard anywhere in its body. A function-and-constructor extractor supplies the
  parameter list and body.
- `unbounded-approval`: an `approve` of an infinite amount
  (`type(uint256).max`, `2 ** 256`, or `uint256(-1)`).

## Why it matters

Setting a privileged address to the zero address is a classic self-inflicted
loss: a zero owner locks administration forever, a zero price feed reverts every
quote, and a zero recipient burns whatever is sent to it. Because the mistake
usually happens once at deployment or in a rarely-called setter, it slips past
manual review. An infinite approval is a standing liability: the allowance never
decreases, so if the spender contract is later upgraded maliciously or exploited,
it can pull the full balance at any time.

## Safe patterns

- Guard every critical address input: `require(newFeed != address(0), "zero")`
  before storing it, in both setters and the constructor.
- Approve the exact amount a spender needs and reset the allowance afterwards, or
  use `safeIncreaseAllowance` / `safeDecreaseAllowance`, instead of a blanket
  `type(uint256).max`.

## Commands

| Command | Purpose |
|---|---|
| `audit-core validation-scan <repo>` | Fold input-validation findings into `static-analysis.json`. |
| MCP `validation_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `input-validation`: `missing-zero-address-check`
medium severity with medium confidence, `unbounded-approval` low severity with
low confidence, appended as a `validation-scan` run so they flow through the
triage and severity pipeline.

## Testing

Golden fixtures cover an unchecked setter, a `require(x != address(0))`-guarded
setter (quiet), an unchecked constructor, an infinite approval, and an exact
approval with a guard (quiet). The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It gates the zero-address check on
setter-like names and constructors, so an address input taken by a differently
named function is not covered, and it treats any `address(0)` in the body as a
guard even if that guard is on a different parameter. Not every infinite approval
is a bug (some integrations require it); triage confirms the spender is trusted.
