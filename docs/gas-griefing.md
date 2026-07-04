# Gas and griefing-depth pass

Gas is an attack surface: a hardcoded stipend can make a send unspendable, and an
unbounded memory copy lets a callee burn the caller's gas. A Phase 3 source-level
pass that folds findings into the triage flow.

## Detectors

- `fixed-gas-stipend`: an ETH send through `.transfer(` or `.send(` with a single
  argument. Both forward a fixed 2300 gas. A balanced-paren argument count
  separates this from a two-argument ERC20 `.transfer(to, amount)`, and
  `safeTransfer` never matches. After the SLOAD and access-list gas repricings
  (EIP-1884, EIP-2929) many smart-contract recipients need more than 2300 gas to
  accept ETH, so the send reverts (`transfer`) or silently fails (`send`).
- `unbounded-returndata-copy`: a low-level call whose returndata is captured into
  a `bytes memory` variable (`(bool ok, bytes memory ret) = x.call(...)`). The
  callee controls the size of the returned data, so it can return a huge blob to
  inflate the memory-copy cost and grief the caller (a return bomb).

## Why it matters

The 2300-gas stipend was meant as reentrancy protection, but it hardcodes a gas
amount into consensus-independent code: once opcodes were repriced, contracts
that used to receive ETH (multisigs, proxies, some vaults) began to fail, and a
withdrawal or refund that relies on `transfer` can become permanently stuck. A
return bomb turns any call to an untrusted contract into a griefing vector: the
caller pays to copy megabytes of returndata it never asked for.

## Safe patterns

- Send ETH with a checked `call{value: amount}("")` and verify the returned
  bool, and prefer the pull-payment pattern so a failing recipient only blocks
  itself.
- Do not copy returndata you do not need: use `(bool ok, ) = x.call(...)` to
  discard it, or `excessivelySafeCall` to bound the number of bytes copied.

## Commands

| Command | Purpose |
|---|---|
| `audit-core gas-scan <repo>` | Fold gas findings into `static-analysis.json`. |
| MCP `gas_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `gas-griefing`: `fixed-gas-stipend` medium
severity with medium confidence, `unbounded-returndata-copy` low severity with
low confidence, appended as a `gas-scan` run so they flow through the triage and
severity pipeline.

## Testing

Golden fixtures cover a `transfer` and a `send` (both flagged), a two-argument
ERC20 transfer and `safeTransfer` (quiet), a checked `call{value}` (quiet), and a
returndata capture. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. A single-argument `.transfer` is treated
as an ETH stipend send; an exotic one-argument token method of the same name
would be reported (rare). The returndata check is line-based, so a capture split
across lines is not matched. The 2300-gas concern is context-dependent (a send to
an EOA is fine); triage confirms the recipient can be a contract.
