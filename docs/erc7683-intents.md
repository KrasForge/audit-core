# ERC-7683 cross-chain intent settlement safety

ERC-7683 standardises cross-chain *intents*: a user signs an order on an origin
chain, a permissionless *filler* fulfils it on the destination chain, and a
settlement layer — often backed by a cross-chain oracle / attestation — repays
the filler on the origin chain. The order/settlement surface (`open` / `resolve`
/ `fill` / `fillOrder`, the `OrderData` / `ResolvedCrossChainOrder` structs, and
the settler / filler / oracle roles) carries a family of settlement bugs. A
Phase 3 source-level pass, scoped to files that reference the ERC-7683 order
surface, folds findings into triage.

## Detectors

- `unvalidated-filler-data`: a `fill` / `fillOrder` that consumes filler-supplied
  `originData` / `fillerData` without validating it against the resolved order.
  The filler controls those bytes, so an unchecked decode lets it settle terms
  the user never signed. Bind the decoded data to the resolved order
  (`keccak256` / `orderId`) before acting on it.
- `unbound-settlement-oracle`: a `settle` / `finalize` that trusts a cross-chain
  oracle / attestation with no source or replay binding — no `nonce`, `orderId`,
  `chainId`, or consumed-order map. A valid attestation can be replayed or bound
  to the wrong order.
- `missing-deadline-enforcement`: a settlement flow whose order model carries a
  `fillDeadline` / `openDeadline` that the function never enforces, so a stale
  order stays fillable forever. Require `block.timestamp <= the order deadline`.
- `filler-controlled-repayment`: a repayment / settlement address taken straight
  from filler input with no check, letting the filler redirect funds. Take the
  recipient from the resolved order and validate it.

## Why it matters

The filler is untrusted and permissionless — every byte it supplies (`originData`,
`fillerData`, the repayment address) is attacker-controlled. Settlement that
trusts those bytes, or an oracle attestation with no order/replay binding, lets a
filler drain the origin-chain escrow or double-settle a single order. Deadlines
are the only bound on how long a signed order stays live; skipping them leaves
orders exploitable indefinitely.

## Safe patterns

- Resolve the order on-chain and compare the filler bytes against it before use.
- Bind every settlement to an `orderId` / `nonce` and mark it consumed.
- Enforce `fillDeadline` / `openDeadline` on the settlement path.
- Derive the repayment recipient from the resolved order, never from filler input.

## Commands

| Command | Purpose |
|---|---|
| `audit-core intent-scan <repo>` | Fold ERC-7683 intent findings into `static-analysis.json`. |
| MCP `intent_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `erc7683-intent`, appended as an `intent-scan`
run. `unvalidated-filler-data`, `unbound-settlement-oracle`, and
`filler-controlled-repayment` are high severity; `missing-deadline-enforcement`
is medium.

## Limitations

Heuristic and scoped to files that reference the ERC-7683 order surface, so a
custom intent protocol that does not use the canonical names is out of scope.
The order-validation and replay-binding checks are structural (they look for the
presence of a `require` / `keccak` / consumed-order map), so a validation routed
through an unusual helper may read as a miss; triage confirms impact.
