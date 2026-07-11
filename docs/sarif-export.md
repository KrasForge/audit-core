# SARIF export

Emitting findings as [SARIF 2.1.0](https://sarifweb.azurewebsites.net/) lights
them up in GitHub code scanning, VS Code, and CI annotations — table stakes for
security tooling, and the triage data model already has everything needed.

## What it does

Reads `static-analysis.json` and maps each finding to a SARIF result:

| SARIF field | Source |
|---|---|
| `ruleId` | finding `detector` |
| `level` | finding `severity` → `error` (critical/high), `warning` (medium), `note` (low/info) |
| `locations` | finding `file` + `line` (region omitted when line is 0) |
| `message` | finding `description` |
| `properties.security-severity` | numeric (GitHub code-scanning ordering) |

Rules are de-duplicated into the SARIF `tool.driver.rules` array and referenced
by `ruleIndex`. When the static-analysis pass produced no findings,
`triaged-findings.json` is used as a **location-less fallback** (its findings
carry final severity and a title but no file/line), so the two sources are never
double-counted.

> **Status:** implemented. `audit-core sarif` emits a code-scanning-valid
> SARIF 2.1.0 document; a ready-to-use workflow uploads it (see below).

## Commands

| Command | Purpose |
|---|---|
| `audit-core sarif [output]` | Write `<output>/findings.sarif` from existing artefacts |
| `audit-core sarif [output] --baseline <old.sarif>` | Emit only findings **new** vs. a prior SARIF baseline (re-audit mode) |
| MCP `export_sarif` | Write the file and return the SARIF document |

## Output

`audit-output/findings.sarif` — a self-contained SARIF 2.1.0 document. Point
GitHub's `upload-sarif` action (or any SARIF consumer) at it:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: audit-output/findings.sarif
```

A ready-to-run workflow that installs audit-core, runs the sweep, exports SARIF
and uploads it lives at
[`.github/workflows/code-scanning.yml`](../.github/workflows/code-scanning.yml).

## Re-audit baseline (`--baseline`)

Pass a prior `findings.sarif` as a **known-issue baseline** and the emitted
document is filtered to only the results that are new relative to it — so a
re-audit surfaces just the NEW findings instead of re-reporting everything. The
default (no `--baseline`) behaviour is unchanged: the full document is written.

```bash
# First audit → keep this as the baseline
audit-core sarif audit-output          # writes audit-output/findings.sarif

# Later re-audit → surface only what's new since the baseline
audit-core sarif audit-output --baseline old-findings.sarif
```

Matching is by a **stable per-result fingerprint** — `ruleId` + physical
location (file URI + region) + message text — so it is independent of result
ordering or the per-document `ruleIndex`. A one-line summary is printed to
stderr:

```
baseline diff: 1 new, 2 fixed, 5 unchanged
```

Each surviving result carries the SARIF-standard `baselineState: "new"`
property (understood by GitHub code scanning). Under the hood:
`result_fingerprint`, `sarif_baseline_diff` (returns `new` / `fixed` /
`unchanged` result sets) and `apply_baseline` in `audit_core.sarif` provide the
unit-testable building blocks.

## Notes

The export is a pure format mapping over artefacts already on disk — it runs no
detectors itself. Run `scan-all` (or the individual `*-scan` passes) first to
populate `static-analysis.json`.
