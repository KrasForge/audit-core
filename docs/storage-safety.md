# Storage and memory-safety pass

Solidity's storage model has sharp edges: deleting a mapping does nothing, and an
uninitialized storage reference points at slot zero. A Phase 3 source-level pass
that folds findings into the triage flow.

## Detectors

- `delete-mapping-noop`: `delete <var>;` where `<var>` is declared as a
  `mapping`. Deleting a whole mapping is a silent no-op: Solidity cannot
  enumerate a mapping's keys, so every entry stays in place. A `delete map[key];`
  with an index (which does clear one entry) is not flagged.
- `uninitialized-storage-pointer`: a struct-typed `storage` local declared with
  no initializer (`Foo storage x;`). An uninitialized storage pointer defaults to
  slot zero, so writing through it overwrites whatever state variable lives
  there. An `= items[i]` initializer is not flagged.

## Why it matters

The mapping delete is a false sense of cleanup: code that "resets" a balances or
allowances mapping with `delete balances;` leaves every balance exactly as it
was, so an accounting reset silently fails and stale entitlements remain
claimable. The uninitialized storage pointer is more violent: it aliases the
contract's first storage slot (often the owner, a supply total, or a
reentrancy-guard flag), so a stray write through it corrupts a critical variable.
Modern compilers reject this as an error, but it still appears in older code and
in assembly-adjacent patterns.

## Safe patterns

- To clear a mapping, delete each entry by key (`delete map[key];`) as you
  process a tracked list of keys, or bump a version / epoch nonce so old entries
  are ignored rather than read.
- Always initialize a `storage` reference at declaration (`Foo storage x =
  items[i];`), or take a `memory` copy when you do not need to write back.

## Commands

| Command | Purpose |
|---|---|
| `audit-core storage-scan <repo>` | Fold storage findings into `static-analysis.json`. |
| MCP `storage_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `storage-safety`, both shapes medium severity
(`delete-mapping-noop` medium confidence, `uninitialized-storage-pointer` low),
appended as a `storage-scan` run so they flow through the triage and severity
pipeline.

## Testing

Golden fixtures cover a whole-mapping delete, a per-key delete (quiet), an
uninitialized storage pointer, and an initialized pointer (quiet). The CLI and
MCP paths are covered end to end.

## Limitations

The pass is source-level and heuristic. Mapping names are collected from
same-file declarations, so a `delete` of a mapping inherited from a base contract
is not matched. The uninitialized-pointer check keys on a struct-typed name
followed by `storage`, so an array-typed uninitialized pointer, or one written
across lines, may be missed; and since compilers 0.5.0 and later reject the
pattern outright, real hits are mostly in legacy code.
