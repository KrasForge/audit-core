# Compiler and pragma pass

The compiler version is part of a contract's security surface: it decides whether
arithmetic reverts on overflow and which known compiler bugs apply. A Phase 3
source-level pass that folds findings into the triage flow.

## Detectors

- `floating-pragma`: a `pragma solidity` constraint that floats, that is a caret
  (`^`, which allows any patch and minor within the major.minor line) or an
  unbounded `>=` / `>` with no `<` upper bound. A bounded range
  (`>=0.8.0 <0.9.0`) and an exact version are not flagged.
- `outdated-pragma`: a `pragma solidity` that permits a pre-0.8 version (`0.0`
  through `0.7`). Before 0.8.0 arithmetic did not revert on overflow or
  underflow, and several compiler bugs were only fixed in later releases.

Both fire per pragma line, so a `pragma solidity ^0.7.6;` is reported as both
floating and outdated.

> **Unimplemented:** a per-version *miscompilation* matrix (the EthTrust SOL-ID
> advisories — source that is correct but miscompiled under a named `solc` range,
> e.g. SOL-2022-6 ABIEncoderV2 tuple-tail corruption on 0.5.8–0.8.15) is **not yet
> detected**. `pragma-scan` currently flags only floating / pre-0.8 pragmas, not the
> per-advisory pattern intersected with its forbidden version range. The planned
> matrix and full SOL-ID list live in
> [`bug classes/35-compiler-miscompilation-advisories.md`](bug%20classes/35-compiler-miscompilation-advisories.md)
> (bug class 35, expanding 19.2).

## Why it matters

A floating pragma means the bytecode that ships can differ from the bytecode that
was tested: a different compiler picked by a CI runner or a downstream integrator
may include a regression, a different optimizer behaviour, or a bug the tested
version did not have. A pre-0.8 pragma is a correctness risk on its own, because
every unguarded add, subtract, or multiply can wrap silently, which is the root
of a whole class of accounting exploits that 0.8's checked arithmetic removes.

## Safe patterns

- Lock the pragma to the exact version you compiled and tested against
  (`pragma solidity 0.8.24;`), or at least a tightly bounded range.
- Use 0.8.x so arithmetic reverts on overflow by default; if a pre-0.8 compiler
  is unavoidable, wrap arithmetic in SafeMath.

## Commands

| Command | Purpose |
|---|---|
| `audit-core pragma-scan <repo>` | Fold compiler findings into `static-analysis.json`. |
| MCP `pragma_scan` | Same, returning the merged artefact. |

## Output

`StaticAnalysisFinding`s tagged `compiler-safety`: `floating-pragma` low severity
with high confidence, `outdated-pragma` medium severity with high confidence,
appended as a `pragma-scan` run so they flow through the triage and severity
pipeline.

## Testing

Golden fixtures cover a caret pragma, a locked pragma (quiet), an outdated locked
pragma, a floating-and-outdated pragma, a bounded range (quiet), an unbounded
`>=`, and the reported line number. The CLI and MCP paths are covered end to end.

## Limitations

The pass reads the pragma text, not the resolved compiler. A bounded range is
treated as non-floating even if its window still spans versions with known
issues, and the outdated check keys on the `0.0` through `0.7` major.minor, so a
range that merely touches a pre-0.8 version through a lower bound is what it
detects. Severity is deliberately low for the floating case; triage weighs it
against the project's build reproducibility.
