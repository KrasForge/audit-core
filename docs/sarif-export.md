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

## Commands

| Command | Purpose |
|---|---|
| `audit-core sarif [output]` | Write `<output>/findings.sarif` from existing artefacts |
| MCP `export_sarif` | Write the file and return the SARIF document |

## Output

`audit-output/findings.sarif` — a self-contained SARIF 2.1.0 document. Point
GitHub's `upload-sarif` action (or any SARIF consumer) at it:

```yaml
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: audit-output/findings.sarif
```

## Notes

The export is a pure format mapping over artefacts already on disk — it runs no
detectors itself. Run `scan-all` (or the individual `*-scan` passes) first to
populate `static-analysis.json`.
