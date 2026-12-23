# Phase 7: Severity triage

**Purpose.** Assign each confirmed finding a defensible, consistent severity (impact ×
likelihood, grounded in the economic and PoC evidence gathered upstream) and
prepare the dedup and dispute material a platform submission will be judged against. p7
does not hunt bugs. It grades and defends the ones already confirmed.

**Position:** after [p6](p6-exploit-development.md), before [p8](p8-reporting.md)

This is the detailed companion to the [`## p7` section of the playbook](../phases.md). The
rubric itself (the impact × likelihood ladder, the confidence axis, the caps and every
platform convention) lives in the [severity model](../severity-model.md). This page
describes how the phase *runs*, and points there for the grading detail.

## What it does

The framework computes a mechanical severity suggestion, and the auditor (you) owns
the accountable grade. p7 is where "we found a bug" becomes "this is a High, here is the
rubric, and here is why it is not a Critical." Three things happen:

- **Calibrate**, map each finding's impact category and likelihood signals to a grade on
  the canonical ladder of Critical, High, Medium, Low and Informational, applying the caps
  that keep an unproven finding from being over-graded.
- **Reframe**, re-express the internal grade in the target platform's conventions:
  Code4rena and CodeHawks tiers, Sherlock's loss floor, Immunefi's payout bands, or
  Cantina's Likelihood × Impact grid. The submission is then graded the way the platform
  expects.
- **Dedup & defend:** score each finding's duplicate-likelihood and prepare dispute
  material for trusted-admin and out-of-scope claims *before* grading, so severities
  survive contest.

The result is a single, internally consistent severity per finding. The same impact ×
likelihood gives the same grade, every High is backed by evidence, and every lowering is
explicitly reasoned.

## Inputs

- `p4_manual_review/findings.json`, the confirmed findings, with root cause,
  classification, access level, affected actors and `file:line`.
- `p6_exploit_development/validated-findings.json`, PoC status and the `economics` block
  (`profitable`, `capitalRequired`, notes) that gates the likelihood axis.
- `p5_dynamic_analysis/test-results.json`, a reproduced or `dynamicallyConfirmed`
  violation tagged with a finding id, which is the strongest validation signal.
- `p6_exploit_development/exploit-chains.json`, chains whose combined impact escalates a
  constituent's grade.
- `p2_threat_modeling/threat-model.json`, trust boundaries and unenforced assumptions that
  calibrate severity, plus the trusted-admin assumptions that back a dispute.
- `p0_scoping/scope.json`, `engagement.platform`, which selects the rubric.

The pipeline's calibrated-confidence model (`audit_core.confidence`) supplies the
confidence prior. See [artifacts](../artifacts.md) for every field these consume.

## Methodology

`/severity` opens with `set_phase("p7")` and runs three sub-phases, each a tool and CLI
subcommand, with a propose-then-apply bridge for the accountable grade. The rubric
detail for every step is in the [severity model](../severity-model.md). This is the
sequence.

### 1. Severity prep (7A): `severity_prep`

Automated and unattended. It maps each finding's classification to an impact category
and typical severity, pre-fills the triage questions, computes the calibrated
confidence score (detection × validation × economic, as a weighted geometric mean over
the observed phases), looks up the platform rubric, and scores
duplicate-likelihood against the historical, in-scope and cross-engagement corpora,
writing `severity-prep.json`. This is the seed the rest refines.

### 2. Calibration (7B): `severity_calibration`

Semi-automated. It combines the 7A signals into a suggestion, detects exploit chains
and computes each chain's escalated severity, annotates condition realism as `likely`,
`unlikely` or `edge-case`, flags design-vs-implementation, and emits guardrail
warnings (`calibrationWarnings`, which are flags rather than auto-downgrades) plus payout
bands, writing `severity-calibration.json`. Likelihood is applied as a set of *caps* (low
confidence, privileged access, single-user scope) except on Cantina, which grades
straight off its Likelihood × Impact grid.

### 3. Dedup & dispute (delegated)

Before grading is finalized, the [`dedup-dispute-analyst`](#subagent-team) specialist
deduplicates the set, scores duplicate-likelihood, and prepares dispute material for
trusted-admin claims ("documented admin power, not a trust bug") and out-of-scope
claims, so a platform cannot invalidate a correct finding on a technicality.

### 4. Triaged findings (7C): `severity_triage`

Final judgment. It applies the suggestions and calibration, validates conditions against
the threat model, resolves each chain to **one** escalated representative so a two-Medium
chain surfaces as a single High rather than two, applies the platform label map, and
re-grades edge cases. The output is `triaged-findings.json`, the input to
[reporting](p8-reporting.md).

### 5. The severity-decision loop: `prepare_severity_decisions`, then `apply_severity_decisions`

> **`severity_triage` must run first.** `apply_severity_decisions` matches proposals
> against the finding records that `severity_triage` writes into `triaged-findings.json`.
> Run it before them and every proposal is skipped, because the file holds no records yet.
> The tool says so: `"triaged-findings.json has no finding records: run severity_triage
> (7C) before apply_severity_decisions"`. It also *writes* `triaged-findings.json` itself,
> so running it first leaves a records-less file that the subsequent `severity_triage`
> merges over. (#1959)

This is the posture-B bridge that lets you, the connected agent, own the accountable
grade *without the framework ever calling an LLM API*. `prepare_severity_decisions` emits
one task per finding carrying the 7A prep and 7B calibration signals. You decide. Then
`apply_severity_decisions` writes `finalSeverity`, `justification` and `overrides` onto the
triaged set, never clobbering an auditor's already-set value. Prefer the pipeline's
confidence `band` as a prior, and override only with a written reason.

## Tools

The p7 gate exposes 5 MCP tools. The names below are the MCP handles, and each has a
dash-cased CLI twin, with the alias in parentheses. Full schemas are in the
[MCP reference, `p7`](../mcp-reference.md) and [CLI reference, `p7`](../cli-reference.md).

| Tool | CLI (alias) | What it does |
|---|---|---|
| `severity_prep` | `severity-prep` (`sp`) | 7A: impact pre-fill, calibrated confidence, platform-rubric lookup, duplicate-likelihood into `severity-prep.json` |
| `severity_calibration` | `severity-calibration` (`sc`) | 7B: impact × likelihood, chain detection/severity, condition annotation, design-vs-impl, payout bands into `severity-calibration.json` (`--params`) |
| `prepare_severity_decisions` | `severity-decisions-prepare` (`sdp`) | Prepare one severity-decision task per finding (7A/7B signals), no LLM call |
| `apply_severity_decisions` | `severity-decisions-apply` (`sda`) | Apply proposed `finalSeverity` / justification into `triaged-findings.json` (never clobbers an auditor grade) |
| `severity_triage` | `severity-triage` (`st`) | 7C: merge the calibrated severities into `triaged-findings.json` (`--params`) |

`--params` (7B and 7C) overrides the platform defaults. The Immunefi payout percentages
and TVL tiers, and the Sherlock loss floors, are tunable through `params["immunefi"]` and
`params["sherlock"]`. The MCP tools take the same overrides: pass a `params` object inline,
or drop a `params.json` in the audit-output or repo root and both tools pick it up.
Previously they accepted neither, so an MCP-driven run silently used the documented
defaults. The Sherlock floors *invalidate* findings, so a contest on non-default thresholds
was graded against the wrong bar. (#2226)
`severity-prep` additionally takes `--prior-findings` (a past engagement's
`triaged-findings.json` / `report.json`) and `--engagement`, which turn on
cross-engagement known-issue matching; the MCP tool resolves the same from
`<output-dir>/prior/` or accepts them inline. (#2222) **Terse returns are on** (`AUDIT_CORE_MCP_TERSE=1`): each tool writes
its artifact and returns a digest + `audit://<name>` resource URI.

## Outputs

All under `audit-output/p7_severity_triage/` as `.json`. Schemas and load-bearing fields in
[artifacts, `p7`](../artifacts.md).

| File | Class | Purpose |
|---|---|---|
| `severity-prep.json` | `SeverityPrep` | Pre-calibration signals: impact category + typical severity, calibrated confidence, platform-rubric prefill, duplicate-likelihood |
| `severity-calibration.json` | `SeverityCalibration` | Calibrated per-finding decisions: impact × likelihood, chain severity, condition realism, design-vs-impl, payout bands, `calibrationWarnings` |
| `triaged-findings.json` | `TriagedFindings` | The final calibrated set (`finalSeverity`, impact, economics, platform label) that feeds reporting |
| `economic-optimum.json` | `EconomicOptimum` | 7D: the capital-feasible attack portfolio maximising net profit, a knapsack solved by `logos` over p6's profitability ledger. Moved here with the tool (#3546); its output directory followed in #3548 |
| `exploit-frontier.json` | `ExploitFrontier` | 7E: the non-dominated exploit set over (profit, capital, detectability). A chain with no ledger row is UNRANKED, not priced at zero (#3546, #3548) |

## Subagent team

`/severity` delegates to `severity-analyst` (lead), which calibrates impact ×
likelihood for every confirmed finding using the severity model and the economic/PoC
evidence, and fans out to one specialist to clean and defend the set first. See
[subagents, p7 team](../subagents.md) for each brief and least-privilege tool scope.

| Agent | Role |
|---|---|
| ★ `severity-analyst` | Lead: grade each finding on the canonical ladder; per finding, output severity, confidence, the impact/likelihood reasoning in a sentence, and the single biggest factor that would move it up or down |
| `dedup-dispute-analyst` | Deduplicate, score duplicate-likelihood vs known issues, and prepare dispute material for trusted-admin / out-of-scope claims |

## Running it

Drive it with the slash command (delegates to the lead), or call the tools directly.

```
/severity <path-to-repo>
```

Equivalently, step through the tools (MCP shown; CLI twins are dash-cased):

```
set_phase("p7")
severity_prep(repo=…)                 # 7A → severity-prep.json
severity_calibration(repo=…)          # 7B → severity-calibration.json
# delegate to severity-analyst → dedup-dispute-analyst, then:
severity_triage(repo=…)               # 7C → triaged-findings.json  ← MUST precede
# …then own the accountable grade (apply matches the 7C records):
prepare_severity_decisions(repo=…)    # one task per finding (no LLM call)
apply_severity_decisions(repo=…)      # write finalSeverity / justification
```

Read `severity-calibration.json` and `triaged-findings.json`, then report the finding table
by calibrated severity (with the rationale for anything borderline) and recommend
`/report`. For a non-EVM target, `pack_bridge` normalises the pack's findings into
`validated-findings.json` first, and p7 runs unchanged on the reused pipeline.

## What good looks like

Every finding carries a calibrated, evidence-backed severity with the rubric stated:
same impact × likelihood gives the same grade; PoC-backed Highs; an explicit lowering
**only** on a proven "not profitable" verdict (an *absent* economics block is not
evidence either way); a duplicate-likelihood band per finding; and disputed
trusted-admin / out-of-scope claims documented with the assumption they rest on. The
confidence axis is reported *separately* from severity (how sure, not how bad) and any
low-confidence finding is flagged for review rather than silently shipped.

## Gotchas

- **Be consistent and state the rubric.** Two findings with the same impact and likelihood
  get the same severity. Inconsistency is the fastest way to lose a dispute.
- **No PoC + lone detector means not High.** Say what evidence would raise it. A reproduced
  exploit is realistic on objective evidence; prose is not.
- **The economics rule is load-bearing, and it runs both ways.** An explicit "not
  profitable" verdict genuinely lowers severity; a bare `{"profitable": false}` default is
  *unobserved*, not a ruling. Weight the Phase-6 verdict only when p6 actually assessed
  the finding. Symmetrically, a p6 economic path proven net-profitable against a
  Critical/High sink raises every finding it cites (via `crossRefs`) to that severity as an
  `impactFloor`, so a corroborated value-at-risk is not capped away for lack of an authored
  PoC. Only the lowering direction had a mechanism before #2225.
- **Platform rubrics differ: grade to the destination.** Code4rena/CodeHawks have no
  Critical tier (top is High) and no Low (sub-Medium becomes QA); Sherlock has no Low
  bucket (sub-Medium is *invalid*) and enforces a strict-Medium loss floor, invalidating a
  correct finding whose loss is below the relative/absolute floor, *but only when the
  loss magnitude is known*; Immunefi requires a runnable PoC for Critical/High and
  scales the payout band by funds-at-risk within a TVL tier, without changing the
  severity value; Cantina grades off an explicit Likelihood × Impact grid (and so
  bypasses the generic caps to avoid double-counting).
- **Confidence is a prior, not a substitute.** Use the pipeline's calibrated `band` and
  override only with a written reason; a missing evidence phase is dropped from the mean,
  never scored as zero. And resolve each chain to one representative. Escalate the
  chain, do not double-count its constituents.

## See also

- [The playbook, `## p7`](../phases.md), [Severity model](../severity-model.md) (the rubric),
  [Phase 6](p6-exploit-development.md), [Phase 8](p8-reporting.md)
- [MCP reference, `p7` group](../mcp-reference.md), [CLI reference, `p7`](../cli-reference.md)
- [Artifacts, `p7`](../artifacts.md), [Subagents, p7 team](../subagents.md)
