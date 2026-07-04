# Gas-parameter and gas-dependence pass

Gas is not a stable constant. The cost of `SLOAD`, `CALL`, account access and
other opcodes has been repriced by hard forks several times, so a gas amount that
was generous when a contract shipped can become too small later. And because the
caller chooses how much gas to supply, any logic that reads `gasleft()` and
branches on it is really branching on caller-controlled input. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `hardcoded-call-gas`: a low-level call that forwards a hardcoded gas literal,
  either the modern brace form (`target.call{gas: 100000}(...)`, also
  `staticcall` / `delegatecall`) or the legacy modifier (`target.call.gas(50000)
  (...)`). A variable gas argument (`gas: gasleft()`, `gas: minGas`) is not
  flagged.
- `gasleft-branch`: a `gasleft()` reading used in a comparison (`< <= > >= == !=`)
  that gates control flow, such as `require(gasleft() > 100000)` or `if (gasleft()
  < minGas)`. A plain measurement (`uint256 g = gasleft();`) is not flagged.

## Why it matters

A baked-in gas stipend is the same failure mode as the fixed 2300-gas stipend on
`transfer` / `send`, but for an arbitrary call: after a repricing, the callee runs
out of gas and the call fails (or, worse, is treated as a soft failure and
silently ignored). Gas-dependent branching is subtler. Because the transaction
sender picks the gas limit, a `require(gasleft() > X)` guard can be satisfied or
starved at will, and the 63/64 rule means an inner call never receives all the
gas the caller nominally holds, so a "we have enough gas to finish" check can be
defeated to force a partial execution or a griefing revert at a chosen point.

## Safe patterns

- Forward all remaining gas to trusted callees, or make any gas limit an explicit,
  governable parameter rather than a source constant, and revisit it when
  upgrading the compiler or after network hard forks.
- Do not gate correctness on `gasleft()`. If a minimum-gas guard is genuinely
  needed (for example to reserve gas for post-call cleanup), document the 63/64
  interaction and treat the supplied gas as untrusted.

## Commands

| Command | Purpose |
|---|---|
| `audit-core gasparam-scan <repo>` | Fold gas-parameter findings into `static-analysis.json`. |
| MCP `gasparam_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `gas-parameter`: `hardcoded-call-gas` at medium
severity and medium confidence, `gasleft-branch` at low severity and medium
confidence, appended as a `gasparam-scan` run so they flow through the triage and
severity pipeline.

## Testing

Golden fixtures cover a brace-form gas literal, a `staticcall` gas literal, the
legacy `.gas(N)` form, a variable gas argument (quiet), a `require(gasleft() >
...)` branch, an `if (gasleft() < ...)` branch, and a plain `gasleft()`
measurement (quiet). The CLI and MCP paths are covered end to end.

## Limitations

The pass is line-oriented and heuristic. Only a numeric gas literal is matched, so
a gas limit assigned to a constant elsewhere and then forwarded is missed, and a
`gasleft()` comparison split across lines is not seen. It does not judge whether a
gas guard is justified, so the `gasleft-branch` shape is intentionally low
severity and meant as a review prompt rather than a definitive defect.
