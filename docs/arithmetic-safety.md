# Arithmetic and precision-safety pass

Silent value loss that Slither does not flag. A Phase 3 source-level pass that
folds findings into the triage flow.

## Detectors

- `unsafe-downcast`: a narrowing integer cast (`uintN` / `intN` with N < 256) of a
  non-literal value truncates the high bits without reverting, a frequent source
  of accounting and storage-packing bugs. Literal casts (`uint8(1)`), full-width
  `uint256` casts, and the SafeCast form (`.toUint128()`, `SafeCast.toUint128`)
  are not flagged.

## Commands

| Command | Purpose |
|---|---|
| `audit-core arithmetic-scan <repo>` | Fold arithmetic findings into `static-analysis.json`. |
| MCP `arithmetic_scan` | Same, returning the merged artefact. |

## Output

Medium-severity `StaticAnalysisFinding`s (detector `unsafe-downcast`, tagged
DASP-3 Arithmetic) appended as an `arithmetic-scan` run, so they flow through the
triage and severity pipeline. This complements the rounding / precision-direction
analyzer, which covers rounding-direction and precision-loss shapes.

## Testing

Raw `uint128`/`int64` downcasts flag while `.toUint128()` and `SafeCast` forms,
full-width casts, and literal casts stay quiet; the CLI and MCP paths are covered
end to end.
