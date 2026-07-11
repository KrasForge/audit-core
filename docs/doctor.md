# Cross-artefact consistency linter (`doctor`)

`audit-core doctor [--run <dir>]` loads every artefact of a run and reports
whether the run is *internally consistent across phases* — the shipped,
repeatable form of the cross-phase review. Where `validate` checks that each
artefact keeps the shape of its golden template, `doctor` checks that
producer→consumer contracts actually hold across the pipeline, so an auditor can
answer "is this run internally consistent before I trust the report?".

It exits **non-zero on any 🔴 (blocking) finding** so it can gate CI or a run;
🟡 findings are advisory and do not affect the exit code.

## Checks

| Check | Severity | What it catches |
|---|---|---|
| **contract** | 🔴 | A top-level key present in a run artefact but absent from the producer's golden schema — undeclared output no consumer contract covers (runtime counterpart of the schema test). |
| **id-join** | 🔴 | A cross-phase id-join that resolves to nothing: a consumer references producer ids at a 0% hit rate (the finding threaded manual review → exploitation → severity triage → report → remediation resolves to empty). |
| **dead-output** | 🟡 | A produced finding id that is read by no downstream phase (produced but unused). |
| **degraded** | 🟡 | An artefact that is empty while `degraded=false` — indistinguishable from a clean pass even though a tool may simply have been skipped. Set `degraded=true` when a tool did not run. |

## Commands

| Command | Purpose |
|---|---|
| `audit-core doctor [<dir>]` | Lint the run directory (default `./audit-output`) |
| `audit-core doctor --run <dir>` | Same, via the `--run` flag |
| `audit-core doctor --json` | Emit the structured report as JSON |

## Output

```
🔴  (1):
  [contract] p8_reporting/report.json
      top-level key 'bogusKey' is not in the golden schema (undeclared output …)
🟡  (1):
  [dead-output] p4_manual_review/findings.json
      exploitation→findings: 1/2 produced id(s) are read by no downstream phase (F-2)

1 blocking (🔴), 1 advisory (🟡).
```

The checking logic lives in `src/audit_core/doctor.py` (unit-testable via
`run_doctor(run_dir)`); the CLI (`_cmd_doctor`) is a thin wrapper.
