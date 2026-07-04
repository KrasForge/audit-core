# Read-only and cross-function reentrancy pass

The classic blind spot Slither misses: view functions read mid-callback by other
protocols (read-only reentrancy), and cross-function reentrancy via shared state
where one entry point holds a lock but its pair does not. This bug class reliably
scores high. The pass is a Phase 3 source-level analysis (regex plus brace-matched
function bodies) that reuses the call-graph notion of an external-call-then-state-
write to flag both classes with low noise.

## Supported inputs

- A target repository (in-scope Solidity under `src/` and `contracts/`).
- Optionally the run's `graph-analysis.json`; its call-graph facts are used as
  the external-call substrate when present.

## Commands

| Command | Purpose |
|---|---|
| `audit-core reentrancy <repo>` | Scan and fold findings into `static-analysis.json`. |
| MCP `reentrancy` | Same, returning the merged artefact. |

This is distinct from the Phase 1 `read_only_reentrancy` composability surface
map; this pass emits findings into the triage flow.

## How it works

1. State and functions. Contract-level state variables and brace-matched
   function bodies are extracted.
2. Read-only reentrancy. For each state-changing function, the state vars written
   after its first external call are computed. A view or pure getter that exposes
   one of those dirtied vars is flagged: an integrating protocol calling the
   getter mid-callback consumes a stale value.
3. Cross-function reentrancy. When a reachable function makes an external call and
   writes a state var, and another reachable function also writes that var, the
   pair is flagged unless both share a reentrancy lock (`nonReentrant`). A lock on
   one entry point but not its pair does not make it safe.
4. Call-graph substrate. When `graph-analysis.json` is present, the external-call
   set comes from the call graph rather than a source re-scan, so an external
   call the source regex cannot see (an interface method call) is still
   recognised. An empty graph falls back to the source scan.

## Output

Findings are high-severity `StaticAnalysisFinding`s appended to
`static-analysis.json` (detectors `read-only-reentrancy` and
`cross-function-reentrancy`), tagged DASP-1 (Reentrancy). Each description
carries the at-risk state variable and the reentry path (function to sibling),
so they flow through the existing triage and severity pipeline.

## Testing

Precision is the product: the read-only and cross-function detectors each have
good/bad tests; call-graph fact consumption is proven to recover an interface
call the regex misses; the output layer carries the path and at-risk var; and a
golden corpus (Curve-style getter, unguarded and both-locked pairs, and a
partial-lock pair) asserts only the bad contracts flag.
