# Disclosure & Embargo (Phase 8.6)

`audit-core disclosure <repo>` (alias `disc`) attaches a **responsible-disclosure
plan** to a finished report: how long each finding is held before public
release, a coordinated-disclosure timeline, the parties to notify, and a
public-release **gate** that stays closed until the embargo elapses.

## What it produces

It reads `triaged-findings.json` (findings + severities) and the engagement's
`engagement-terms.json` disclosure clause (policy, embargo days, publication
rights, security contact) and builds:

- **Per-finding embargo** — a window scaled by severity (default critical/high
  90d, medium 60d, low 30d, info 0d), or scaled from the engagement's
  `embargoDays` when set. With a report date supplied, each finding gets an
  absolute `publicOn`.
- **Coordinated-disclosure timeline** — `report-delivered` (day 0) →
  `vendor-ack` → `fix-deployed` → `public-release` (at the max embargo), with
  absolute dates when a report date is given.
- **Parties** — security contact, auditor, publication-rights holder.
- **Public-release gate** — `readyForPublic` is `true` only when `today` is on or
  after the last embargo's public-release date (or the policy is `immediate`);
  otherwise it stays closed with a rationale.

Dates are **inputs** (`--report-date`, `--today`) rather than read from the wall
clock, so a run is deterministic and reproducible.

## Output

`p8_reporting/disclosure.json` (`DisclosurePlan`): `policy`, `reportDate`,
`parties[]`, `timeline[]` (`DisclosureTimelineEntry`), `embargoes[]`
(`FindingEmbargo`), `maxEmbargoDays`, `readyForPublic`, and `gateRationale`.

## CLI / MCP

- CLI: `audit-core disclosure <repo>` (alias `disc`), `--report-date`,
  `--today`, `--vendor-ack-days`, `--fix-days`, `--engagement-terms`,
  `--triaged-findings`, `--markdown`, `--output-dir`.
- MCP tool: `disclosure`.
