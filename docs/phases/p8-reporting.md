# Phase 8: Reporting

**Purpose.** Assemble the client-ready report from the pipeline's confirmed,
severity-calibrated findings (the executive summary, the per-finding write-ups, the
calibrated severity table and a disclosure plan), then scrub every secret before
anything leaves the machine. This phase **presents. It does not invent.**

**Position:** after [p7](p7-severity-triage.md), before [p9](p9-remediation.md)

This is the deep-dive companion to the [`## p8` section of the playbook](../phases.md);
it expands the tool surface, methodology, artifacts, and subagent team. The report is
the most outward-facing artifact the pipeline emits, so the load-bearing work here is
half assembly and half *hygiene*: every claim traced, every remediation actionable, every
credential redacted. The rendering, SARIF, and redaction machinery is documented in depth
in [reporting](../reporting.md); this page is the phase workflow.

## What it does

p7 froze *how bad each finding is*. p8 turns the whole pipeline's artifacts into a
deliverable a human can act on:

- **Executive summary + system overview**, the protocol in a paragraph, scope,
  methodology, and the headline result (counts by severity, key risk themes); plus
  architecture, trust boundaries, and dependencies from the fingerprint / threat model.
- **Per-finding write-ups**, title, severity + confidence, affected `file:line`, a
  narrative description, impact (quantified), root cause, attack scenario,
  proof of concept (or a plain "no PoC: \<what is missing\>"), concrete
  remediation, CWE/SWC tags, cross-tier corroboration (`mergedFrom`) and the per-finding
  disclosure track. All render in `report.md` / `report.html` (#2199, #2197).
- **The calibrated severity table**, counts by tier, carried straight from p7 so the
  report and the calibration agree.
- **Coverage honesty**, the phases/tools that ran vs. degraded, so an *absence* of
  violations never reads as a clean pass.
- **Disclosure / embargo plan**, per-finding windows, a coordinated timeline, and the
  public-release gate.

Unlike a raw JSON dump, the output is a synthesized deliverable: the
[`report-writer`](#subagent-team) assembles it and the
[`disclosure-redaction-reviewer`](#subagent-team) gates it before it ships.

## Inputs

- `p7_severity_triage/triaged-findings.json`, the calibrated findings (severity +
  confidence per finding) that become the report body and the severity table.
- `p4_manual_review/findings.json`, the confirmed findings and their `file:line`
  evidence.
- `p6_exploit_development/validated-findings.json` (+ `exploit-chains.json`), the PoCs
  and the multi-step chains folded into the chained-exploits section.
- `p0_scoping/scope.json` + `target-profile.json`, scope, commit, platform, and the
  protocol context for the meta and system-overview sections.
- Coverage signals from p3/p5 (static, coverage, fuzz, mutation, invariant) for the
  coverage dashboard.

See [artifacts](../artifacts.md) for every field these consume.

## Methodology

The framework makes no generative-model call. You draft the prose, and the tools marshal and
validate it. `/report` opens with `set_phase("p8")` and follows three sub-phases,
8A, then 8B, then 8C, plus two supporting tools.

### 1. Prep (8A): marshal into the report skeleton

`report_prep` does cross-tier dedup (collapse the same locus+class reported by
static/manual/dynamic into one finding carrying the union of evidence), builds the
report meta (commit, platform, scope, date, tools-used, methodology, coverage
limitations), assigns finding IDs (`C-01`/`H-01`/`M-01`/`L-01`/`I-01`, grouped by
severity, sorted confidence-desc), pre-fills write-up templates, selects the platform
template, and pre-sorts the submission order, writes `report-prep.json`.

### 2. Author loop: the propose-then-apply bridge

*You* draft the authoring-heavy prose under posture-B, never the framework.
`prepare_report_writeups` emits one task per finding, plus a `summary` task, carrying the
structured data and the target prose fields. You draft. Then `apply_report_writeups` folds
your text back in, filling only blank prose (title, impact, description,
attackScenario, recommendation, exec summary and overview) and never overwriting the
auditor. `merge_report` upserts by finding id, so a re-run preserves hand-written prose.

### 3. Validation (8B): auditor-triage checks

`report_validation` runs five checks before the report ships, writes
`report-validation.json`: **hardening** (vague root cause, unquantified impact, missing
PoC/code link, ambiguous wording, unstated precondition); **completeness** (the 8
required fields, a `poc` of `"see attached"` / `"tbd"` / `"n/a"` counts as *missing*);
**packaging** mistakes (impact inflation, dangerous "just add X" recommendations);
**platform compliance** (CodeHawks and
Hats have rubrics now, and a platform 8A knows but 8B has no rubric for is recorded as
*unchecked* rather than reported compliant (#2204)); and **dispute pre-prep** (per-pattern
counterarguments for privileged-actor / rounding / DoS / oracle / reentrancy /
design-issue).

### 4. Writing + assembly (8C): render the deliverable

`report_write` writes the exec summary + system overview, polishes prose (deriving
CWE/SWC tags + a per-finding status), formats per platform, sequences submissions,
annotates disputes, folds in chained exploits (from p6.7) and token & signature
compatibility (from p1 value-flow), and renders `report.json` + Markdown. `--html`
emits a self-contained, themed `report.html`; `--view full|exec|submission|all` tailors
the audience; `--theme theme.json` brands it. The document embeds a print stylesheet, so
"Print, then Save as PDF" produces the PDF deliverable with no runtime dependency. See
[reporting › rendering](../reporting.md#rendering) for the full flag/theme detail.

### 5. Coverage + disclosure + SARIF

`coverage_dashboard` merges 7 siloed signals into one per-contract matrix, writing
`coverage.json`. `disclosure` builds the responsible-disclosure and embargo plan, writing
`disclosure.json`. For CI, `export_sarif` maps findings to SARIF 2.1.0; see
[reporting › SARIF](../reporting.md#sarif-export-for-ci). It is cross-cutting, and `/sarif`
also drives it.

### 6. Redaction: before anything leaves the machine

Both render paths (Markdown, HTML) and the SARIF export route through the
`audit_core.redact` guard, a conservative, fail-closed pass that masks PEM keys, RPC
URLs with embedded keys, webhooks, `key=value` secrets, bearer/JWT/cloud tokens, 64-hex
private keys, and BIP-39 mnemonics as `[REDACTED]`, while leaving EVM addresses and
selectors intact. It is the *machine* backstop; the `disclosure-redaction-reviewer` still
hand-scans PoCs/logs. See [reporting › redaction](../reporting.md#redaction-before-anything-leaves-the-machine).

## Tools

The p8 gate exposes 7 MCP tools. The names below are the MCP handles, and each has a
dash-cased CLI twin with an alias. Full schemas are in the
[MCP reference](../mcp-reference.md) and [CLI reference](../cli-reference.md).

| Tool (MCP) | CLI, alias | What it does |
|---|---|---|
| `report_prep` | `report-prep`, `rep` | 8A: dedup, meta, finding IDs, template pre-fill, writes `report-prep.json` |
| `report_validation` | `report-validation`, `rv` | 8B: hardening / completeness / packaging / compliance / dispute checks, writes `report-validation.json` |
| `prepare_report_writeups` | `report-writeups-prepare`, `rwup` | 8C: one authoring task per finding (+ summary), no LLM call |
| `apply_report_writeups` | `report-writeups-apply`, `rwa` | 8C: fold your drafted prose back in (fill-blank-only) |
| `report_write` | `report-write`, `rw` | 8C: exec summary, polished findings, render `report.json` + `.md` (+ `--html`/`--view`/`--theme`) |
| `coverage_dashboard` | `coverage-dashboard`, `covdash` | Per-contract coverage matrix, writes `coverage.json` |
| `disclosure` | `disclosure`, `disc` | Responsible-disclosure / embargo plan, writes `disclosure.json` |

`export_sarif` (`sarif`) is cross-cutting. It is reachable here for CI export, and
[`/sarif`](../phases.md) drives it standalone. Terse returns are on
(`AUDIT_CORE_MCP_TERSE=1`), so each tool writes its artifact and returns a digest plus an
`audit://<name>` resource URI. A missing binary degrades gracefully with a
`skippedReason`.

## Outputs

All under `audit-output/p8_reporting/` as `.json` (+ rendered `.md`/`.html`). Schemas and
load-bearing fields in [artifacts](../artifacts.md).

| File | Class | Purpose |
|---|---|---|
| `report.json` (+ `report.md`/`.html`) | `Report` | The final report: exec summary, system overview, per-finding write-ups, submission order, traceability, chained exploits, token compatibility |
| `report-prep.json` | `ReportPrep` | Marshalled findings + scope into the skeleton: meta, `findingIds`, `preFilled` write-ups, `platformTemplate`, `submissionPreSort` |
| `report-validation.json` | `ReportValidation` | Pre-ship checks: `hardeningFlags`, `completenessChecks`, `packagingWarnings`, `platformCompliance`, `disputePrep` |
| `coverage.json` | `CoverageDashboard` | Per-contract coverage over static/manual/fuzz/invariant/mutation/monitor tiers: `detectorsRun`, `mutationScore`, `gaps` |
| `disclosure.json` | `DisclosurePlan` | Embargo plan + public-release gate: `timeline`, per-finding `embargoes`, `maxEmbargoDays`, `readyForPublic`, `safeHarbor` |
| `gas-optimizations.json` (+ `.md`) | *(a slice of `Report`)* | The gas deliverable, written whenever the audit graded anything `Gas`: an instance table with estimated savings. Code4rena and CodeHawks award and judge the gas pot separately, so it ships as its own submission rather than as rows in the findings table (#3674) |

## Subagent team

`/report` delegates to `report-writer` as the lead. It assembles the report from the
artifacts, then gates it through the redaction and disclosure specialist before anything is
shared outward. See [subagents](../subagents.md) for each brief and least-privilege tool
scope. Both are scoped tight: no external MCP servers, and no on-chain or GitHub write.

| Agent | Role |
|---|---|
| ★ `report-writer` | Lead: exec summary, per-finding write-ups (impact / root cause / PoC / remediation), the calibrated severity table; presents, never invents |
| `disclosure-redaction-reviewer` | Last gate before anything leaves the machine: run the redaction guard, hand-scan PoCs/logs, plan responsible disclosure / embargo, confirm coverage honesty; returns a go/no-go (`effort: medium`) |

## Running it

Drive it with the slash command (delegates to the lead), or call the tools directly.

```
/report <path-to-repo>
```

Equivalently, step through the load-bearing tools. The MCP names are shown, and the CLI
twins are dash-cased:

```
set_phase("p8")
report_prep(repo=…)             # dedup, IDs, skeleton → report-prep.json
report_validation(repo=…)       # hardening / completeness / packaging → report-validation.json
prepare_report_writeups(repo=…) # authoring tasks → (you draft the prose)
apply_report_writeups(repo=…)   # fold drafted prose back in (fill-blank-only)
report_write(repo=…)            # render report.json + report.md
coverage_dashboard(repo=…); disclosure(repo=…)
```

For a branded client deliverable, add rendering flags on the CLI:

```bash
audit-core report-write ./target --html --view all --theme theme.json --markdown
```

Report the final severity table and the path to the rendered report. If a fix-branch
exists, recommend [`/remediate`](p9-remediation.md).

## What good looks like

A complete, evidence-backed report where every claim traces to an artifact or cited
code, each finding carries the eight required fields (with a real inline PoC or a plain
"no PoC: \<what is missing\>"), remediations are specific and actionable (not "consider
reviewing"), the calibrated severity table matches p7, coverage limitations are stated
honestly, and the output is secrets-clean after the redaction guard. Chained exploits
that reach a larger impact than any single finding are surfaced as their own narrative.

## Gotchas

- **Redaction is mandatory before anything goes outward.** Reports, SARIF, and disclosure
  packages can carry private RPC URLs, API keys, or seed mnemonics pulled from artifacts
  (embedded PoCs, tool logs, quoted source). The renderer applies `audit_core.redact` on
  both the Markdown and HTML paths and the SARIF export routes through it too, but the
  guard is a backstop, never paste a secret into chat or a report yourself.
- **Present, do not invent.** Every claim traces to an artifact or cited code; if a finding
  lacks a PoC, say so plainly rather than overstating it. A `poc` of `"see attached"` /
  `"tbd"` / `"n/a"` counts as *missing*.
- **Actionable remediations only.** Write specific changes, not "consider reviewing", and
  do not blindly recommend "add `nonReentrant`" without saying why. 8B flags both.
- **Coverage honesty.** Name the phases/tools that degraded or were skipped; an *absence*
  of violations must never read as a clean pass.
- **A theme `logo` must be a `data:` URI.** Any other URL is dropped so the HTML stays
  fully offline.

## See also

- [The playbook (`## p8`)](../phases.md), [Phase 7](p7-severity-triage.md), [Phase 9](p9-remediation.md)
- [Reporting (assembly / rendering / SARIF / redaction)](../reporting.md) (the depth reference for this phase)
- [MCP reference (`p8` group)](../mcp-reference.md), [CLI reference (`p8`)](../cli-reference.md)
- [Artifacts (`p8`)](../artifacts.md), [Subagents (p8 team)](../subagents.md)
