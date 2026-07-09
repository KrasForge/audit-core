# One-command pipeline (`run`)

`audit-core run <repo>` executes the fully-automated phases (**0 → 3**) in
dependency order — the single biggest usability win over chaining ~15
subcommands by hand. Each phase's artefact is threaded into the next through
`audit-output/`, and `validate` runs between phase groups so a bad artefact
can't silently poison downstream work.

Phases 4–9 are manual / semi-automated (LLM or human input), so the default
sweep stops at phase 3.

## What it runs

The ordered automated sweep: scoping (0) → fingerprinting (1) → threat modeling
(2) → automated triage (3), finishing with the aggregate `scan-all` detector
sweep and triage. Each step is executed as a CLI subprocess, reusing that
handler's existing wiring and isolating failures.

Fingerprinting (1) also runs the offline composability/integration passes
(`fork-delta`, `return-value-assumptions`, `token-compatibility-matrix`,
`read-only-reentrancy`, `permit2-scan`, `integration-packs-scan`,
`composability-scan`), and threat modeling (2) runs the extended analyses
(`cross-chain-code-scan`, `config-interaction`, `assumption-liveness`,
`state-machine-analysis`, `checklist`) once the threat model exists.

## Commands

| Command | Purpose |
|---|---|
| `audit-core run <repo>` (alias `all`) | Run phases 0→3 end to end |
| MCP `run_pipeline` | Same, returning the run summary |

### Flags

| Flag | Effect |
|---|---|
| `--from N` / `--to N` | Restrict to a phase range (default 0→3) |
| `--only N` | Run just phase N (overrides `--from`/`--to`) |
| `--skip-tools` | Skip external tool invocations in each phase |
| `--keep-going` | Continue past a failed phase instead of aborting |
| `--output-dir DIR` | Output directory (default `<repo>/audit-output`) |

## Output

All standard artefacts under `audit-output/`, plus a `run-summary.json` (and a
printed summary):

```
Pipeline run — /path/to/repo
  ✓ [p0] scope-recon
  ✓ [p0] provenance-check
  ...
  validate after phase 0: 0 errors, 0 warnings
  validate after phase 1: 0 errors, 0 warnings
done: 29 ok, 0 failed across phases [0, 1, 2, 3]
```

The summary records each step's `ok`/`error`, the between-phase validation
results, `phasesRun`, and `ok`/`failed` counts. By default `run` aborts on the
first failing phase (exit 1); `--keep-going` runs everything and reports.

## Notes

`run` covers the deterministic sweep. It does not run phases 4–9, and (like the
individual phases) external tools degrade gracefully when absent — pass
`--skip-tools` to skip them entirely.
