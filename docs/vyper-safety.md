# Vyper version-advisory pass

`pragma-scan` covers the Solidity compiler; this is its Vyper sibling. A Vyper
contract compiled with an advisory-affected compiler can be miscompiled even when
the source is correct — most notably the `@nonreentrant` reentrancy-guard
miscompilation across **Vyper 0.2.15–0.3.0**, where a source-correct guard did
*not* lock in the emitted bytecode. That is the July-2023 Curve / Vyper exploit
that drained several pools. A Phase 3 source-level pass over the repo's `.vy`
sources.

Vyper files are `.vy`, which the Solidity source gatherer skips, so this pass
gathers its own files and is **not** part of the Solidity [`scan-all`](scan-all.md)
aggregate — run it explicitly on a Vyper (or mixed) target.

## Detectors

- `vyper-known-bad-version`: a Vyper contract pinned (via `# @version` or
  `# pragma version`) to a version in a known advisory range — the reentrancy-lock
  family `0.2.15` / `0.2.16` / `0.3.0`. A source-correct `@nonreentrant` guard may
  be absent in bytecode, so reentrancy-sensitive paths are unprotected.
- `vyper-floating-version`: a floating / unpinned Vyper version pragma (a `^`,
  `~`, `~=`, `>=`, `<`, `>`, `*`, or comma range), so the contract can compile
  under an unintended — possibly advisory-affected — compiler.

## Why it matters

Unlike a source-level bug, a compiler advisory means the code a reviewer reads is
correct but the deployed bytecode is not: the classic case is a `@nonreentrant`
lock that compiles yet does not lock, so a reentrancy guard the auditor confirmed
in source is simply not present on-chain. Pinning an exact, advisory-clean Vyper
version is the only reliable mitigation.

## Commands

| Command | Purpose |
|---|---|
| `audit-core vyper-scan <repo>` | Fold Vyper version-advisory findings into `static-analysis.json`. |
| MCP `vyper_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `compiler-safety`, appended as a `vyper-scan` run:
`vyper-known-bad-version` (medium severity, high confidence) and
`vyper-floating-version` (low severity, high confidence), so they flow through the
triage and severity pipeline.

## Testing

Golden fixtures cover a pinned advisory version (`# @version 0.3.0`, `# pragma
version 0.2.16`), a floating `^` / `~=` pragma, and an exact advisory-clean pin
(`0.3.10`, `0.4.0`) that stays quiet. The CLI and MCP paths are covered end to end.

## Limitations

The pass checks the *declared* version against a static advisory set; it does not
compile the contract or diff its bytecode. The advisory set is the load-bearing
reentrancy-lock family (0.2.15–0.3.0); newer point advisories can be added to
`_BAD_VERSIONS` as they are published. A contract with no version pragma at all is
not flagged here (the compiler will reject it anyway).
