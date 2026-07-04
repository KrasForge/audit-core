# Governance and flash-loan pass

On-chain governance decides who can move a protocol's funds, so a weak vote or a
replayable proposal is a direct path to loss. A Phase 3 source-level pass, scoped
to governance-like files (those referencing `proposal`, `castVote`, or
`Governor`), that folds findings into the triage flow.

## Detectors

- `live-balance-voting`: voting weight read from a live `balanceOf(...)` in a
  vote-like function, with no snapshot anywhere in the file (`getPastVotes` /
  `getPriorVotes` / `getPastTotalSupply` / `checkpoints` / `snapshot`). Because
  the weight is measured at vote time, an attacker can flash-loan the governance
  token, cast a decisive vote, and repay in the same transaction.
- `proposal-double-execution`: an `execute` / `_execute` function that runs a
  proposal's actions with a low-level `.call` / `.delegatecall` but never
  references an `executed` flag anywhere. Without a one-shot guard, the same
  proposal can be executed more than once (double spend, repeated privileged
  action).

## Why it matters

Flash-loan governance has passed and executed malicious proposals against real
protocols: if voting power is not snapshotted at proposal time, borrowed tokens
count, and a single block is enough to seize control. A proposal that can execute
twice turns any one-time transfer or parameter change into a repeatable one, so a
narrowly-passed or already-spent proposal can be replayed for more.

## Safe patterns

- Snapshot voting power at proposal creation and read it with `getPastVotes`
  (ERC20Votes / ERC20Snapshot). Never count a live `balanceOf`; borrowed tokens
  must not vote.
- Mark a proposal executed before running its actions and require it is not
  already executed: `require(!p.executed); p.executed = true;` ahead of the
  external calls, so a re-entrant or repeated call cannot run it again.

## Commands

| Command | Purpose |
|---|---|
| `audit-core governance-scan <repo>` | Fold governance findings into `static-analysis.json`. |
| MCP `governance_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `governance`, both shapes high severity
(`live-balance-voting` medium confidence, `proposal-double-execution` low),
appended as a `governance-scan` run so they flow through the triage and severity
pipeline.

## Testing

Golden fixtures cover live-balance voting, snapshot voting (quiet), an unguarded
`execute`, an `executed`-guarded `execute` (quiet), and a non-governance token
that is ignored. The CLI and MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. It treats any reference to an `executed`
flag as a guard, so a flag that is declared but never enforced would be missed,
and it recognises the common snapshot function names, so an unusual custom
snapshot may still be reported. Missing timelocks and quorum manipulation need
cross-contract reasoning and are out of scope here; triage confirms
exploitability.
