# Latent context-hazard pass

Two constructs that are correct in isolation but wrong in a specific runtime
context: an `immutable` behind a proxy, and logic that trusts `tx.gasprice`. A
Phase 3 source-level pass that folds findings into the triage flow. Both shapes
are low confidence and meant as review prompts.

## Detectors

- `immutable-in-upgradeable`: an `immutable` state variable declared in a file
  that also shows upgradeable signals (an `Initializable` / `UUPSUpgradeable` /
  `*Upgradeable` base, an `initializer` / `reinitializer` modifier, or an
  `__*_init` function). A non-upgradeable contract that uses immutables (the
  correct, gas-cheap pattern) is not flagged.
- `tx-gasprice-dependence`: `tx.gasprice` used adjacent to a comparison
  (`< <= > >= == !=`) or an arithmetic operator, gating a branch or feeding a
  refund / reward computation. A plain read into a variable is not flagged.

## Why it matters

An `immutable` is set once, by the constructor, and burned into the deployed
bytecode. That is exactly what a proxy pattern breaks: the proxy holds the state
and delegatecalls into a separate implementation contract, and the
implementation's constructor runs only when the implementation is deployed, in the
implementation's own context, never in the proxy's. So an upgradeable contract
that reads an `immutable` reads whatever value was compiled into the
implementation, typically the zero value, for every proxy that points at it, a
subtle and total misconfiguration of an address, a fee, or a cap. The
`tx.gasprice` case is a gameability issue: the transaction sender chooses the gas
price, and since EIP-1559 the value a contract observes is the effective gas price
derived from base fee plus priority fee, which the sender still influences, so a
gas rebate, a priority queue, or a "must pay at least X gwei" gate can be steered
by whoever is calling.

## Safe patterns

- In an upgradeable contract, set the value in the `initializer` into an ordinary
  storage variable instead of an `immutable`, or move the immutable to a
  non-upgradeable helper that the proxy calls rather than delegatecalls.
- Do not branch on or compute payouts from `tx.gasprice`; if a gas cost needs to
  be reimbursed, meter it explicitly and cap it, treating the sender-supplied
  value as untrusted.

## Commands

| Command | Purpose |
|---|---|
| `audit-core context-hazard-scan <repo>` | Fold context-hazard findings into `static-analysis.json`. |
| MCP `context_hazard_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `deployment-context`: `immutable-in-upgradeable`
at medium severity and low confidence, `tx-gasprice-dependence` at low severity
and low confidence, appended as a `context-hazard-scan` run so they flow through
the triage and severity pipeline.

## Testing

Golden fixtures cover an immutable in an `Initializable` contract (flagged), an
immutable in a plain constructor contract (quiet), a `tx.gasprice` comparison and
an arithmetic use (both flagged), a plain `tx.gasprice` read into a variable
(quiet), and a clean contract. The CLI and MCP paths are covered end to end.

## Limitations

Both detectors are file-scoped heuristics. The immutable check treats any
upgradeable signal anywhere in the file as applying to every immutable in it, so a
file that mixes an upgradeable contract with a non-upgradeable helper that uses
immutables produces false positives; and it keys on textual signals, so an
upgradeable contract that avoids all of them is missed. The `tx.gasprice` check
sees only a direct use next to an operator, so a value read into a variable and
compared later is not tracked.
