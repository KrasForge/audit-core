# Oracle answer-validation pass

The [oracle safety pass](oracle-safety.md) already flags a stale feed and a raw
spot-price read. This pass covers the two Chainlink validations it does not: a
missing bound check and a missing L2 sequencer-uptime check. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `unchecked-chainlink-bounds`: a Chainlink read (`latestRoundData`,
  `latestAnswer`, `getRoundData`, `latestRound`) whose answer is consumed with no
  `minAnswer` / `maxAnswer` bound comparison anywhere in the file. Reported per
  read site.
- `missing-sequencer-uptime`: a Chainlink read with no sequencer-uptime feed
  reference (`sequencer`, `uptimeFeed`, `gracePeriod`) in the file.

Both are file-scoped: a read site is flagged only when the corresponding guard
token appears nowhere in the same file, so a contract that already validates is
quiet.

## Why it matters

A Chainlink aggregator has a built-in circuit breaker: if the real price moves
outside the configured `minAnswer` / `maxAnswer` band, the feed keeps returning
the band value rather than the true price. That value is fresh, so a staleness
check (which the oracle pass already looks for) passes, and a protocol that trusts
it prices collateral or debt at a floor or ceiling that no longer reflects the
market, the exact setup behind several liquidation and borrowing exploits. The
sequencer check is an L2-specific companion: on an optimistic or zk rollup, if the
sequencer is down, price feeds go stale in a way that only the L2 sequencer-uptime
feed reveals, and a contract that reads a price during that window (or its grace
period) acts on unreliable data.

## Safe patterns

- After reading `latestRoundData`, require the answer to sit strictly inside the
  aggregator's `minAnswer` / `maxAnswer` bounds, and revert otherwise.
- On an L2, read the Chainlink sequencer-uptime feed first, require the sequencer
  to be up and past its grace period, and only then consume the price feed.

## Commands

| Command | Purpose |
|---|---|
| `audit-core oracle-guard-scan <repo>` | Fold oracle-validation findings into `static-analysis.json`. |
| MCP `oracle_guard_scan` | Same, returning the merged artefact. |

The pass also runs as part of `audit-core scan-all`.

## Output

`StaticAnalysisFinding`s tagged `oracle-validation`: `unchecked-chainlink-bounds`
at medium severity and medium confidence, `missing-sequencer-uptime` at low
severity and low confidence (an L1-only deployment does not need the check),
appended as an `oracle-guard-scan` run so they flow through the triage and
severity pipeline.

## Testing

Golden fixtures isolate each shape: a contract with a sequencer feed but no bound
check (only the bounds shape), one with a bound check but no sequencer feed (only
the sequencer shape), one with neither guard (both shapes), one with both guards
(quiet), and one with no Chainlink read at all (quiet). The CLI and MCP paths are
covered end to end.

## Limitations

The pass is a file-scoped heuristic: it decides that a guard is present if its
token appears anywhere in the same file, so a bound or sequencer check implemented
in a separate base contract or library is not seen and the read is flagged even
though it is validated. Conversely, a file that merely mentions `minAnswer` in a
comment is treated as guarded. The sequencer shape is deliberately low confidence
because it fires on L1 deployments that do not need the check.
