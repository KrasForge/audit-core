# Severity model

Phase 7 calibrates each confirmed finding to a defensible, consistent severity:
impact × likelihood, not gut feel. The machinery lives in
`src/audit_core/phases/p7_severity_triage/`. This page is the rubric it applies
and the code that enforces it. The framework computes the mechanical suggestion,
and the auditor owns the accountable grade.

## The calibration pass

Phase 7 runs three sub-phases, each a separate MCP tool and CLI subcommand. They
feed `triaged-findings.json`, which is the input to reporting.

| Sub-phase | Tool | Module | Writes |
|---|---|---|---|
| 7A: automated prep | `severity_prep` | `automated_severity_prep.py` | `severity-prep.json` |
| 7B: semi-automated calibration | `severity_calibration` | `semi_automated_calibration.py` | `severity-calibration.json` |
| 7C: manual judgment | `severity_triage` | `manual_severity_judgment.py` | `triaged-findings.json` |

Two posture-B tools let a connected agent (you) propose the accountable
grade without the framework ever calling an LLM API:

| Tool | Module | What it does |
|---|---|---|
| `prepare_severity_decisions` | `severity_proposals.py` | One task per finding carrying the 7A prep + 7B calibration signals |
| `apply_severity_decisions` | `severity_proposals.py` | Writes `finalSeverity` / `justification` / `overrides` onto `triaged-findings.json`, never clobbering an auditor's value |

`set_phase("p7")` scopes each per-phase run. The `severity-analyst` subagent
orchestrates the whole pass. See [Tools & subagent](#tools--subagent).

## Impact

What a successful exploit costs: funds at risk and whose, protocol solvency,
governance capture, griefing or DoS, or data and soundness. Use the value-flow
map from fingerprinting to size it concretely. 7A.1 maps a finding's
classification to an impact category and a *typical* severity, which is the
seed the rest of the pass refines:

| Classification | Impact category | Typical severity |
|---|---|---|
| `theft` | User fund theft (permissionless) | **Critical** |
| `theft` (privileged actor) | User fund theft (privileged) | Medium |
| `insolvency` | Insolvency / bad debt | High |
| `permanent-freeze` | Permanent fund freeze | High |
| `governance-capture` | Governance capture | High |
| `replay` | Replay / double-spend | High |
| `temporary-freeze` | Temporary fund freeze | Medium |
| `dilution` / `unfair-redemption` | Dilution / unfair redemption | Medium |
| `oracle-abuse` | Oracle abuse | Medium |
| `dos` | Loss of liveness (DoS) | Medium |
| `trust-violation` | Trust model violation | Medium |
| `misconfiguration` | Misconfiguration risk | Low |
| `information-leak` | Information leakage | Low |

Alongside the category, 7A.1 also infers **scope**: `protocol-wide`,
`multi-user` or `single-user`. `theft`, `insolvency`, `permanent-freeze`,
`governance-capture` and `replay` are protocol-wide by default. Scope matters
because it caps severity downstream, and single-user caps Critical at High.

## Likelihood

Preconditions, attacker capital, whether the attack is net-profitable,
repeatability, and whether a working PoC exists. These are the signals 7A and 7B
read:

| Signal | Where it comes from | Effect |
|---|---|---|
| **Access level** | actor / trust-level / precondition text maps to `privileged` \| `permissionless` \| `conditional` | Privileged or conditional lowers likelihood; permissionless raises it |
| **Economics** | Phase 6 `economics` block (`profitable`, `capitalRequired`, notes) | An explicit "not profitable" verdict genuinely lowers severity; an *absent* economics block does not |
| **PoC / reproduction** | intrinsic PoC, or a p5 `test-results.json` violation tagged with the finding id | A reproduced exploit is realistic on objective evidence, not prose |
| **Condition realism** (7B.3) | condition / precondition / assumption text | `likely` \| `unlikely` \| `edge-case`: edge-case conditions push severity down |
| **Threat-model context** | p2 `threat-model.json`: crosses a high-risk trust boundary / violates an unenforced assumption | Calibrates severity to the unenforced boundary/assumption (`threat_context.py`) |

> The economics rule is load-bearing and easy to get wrong: weight the Phase-6
> verdict only when p6 actually assessed the finding. A bare `{"profitable":
> false}` default is *unobserved*, not a "not profitable" ruling.

## The ladder

`audit_core.exploit_chaining.severity_rank` owns the canonical rank ordering. It
is the single source of truth shared with Phase 6, so the two phases can never
drift (#1174). 7B derives its label-to-rank maps from it, and 7C re-states the
same numbers:

| Severity | Rank |
|---|---|
| Critical | 4 |
| High | 3 |
| Medium | 2 |
| Low | 1 |
| Informational | 0 |

**Impact × likelihood determines the grade.** The default path seeds from the impact table's
typical severity, then applies likelihood as a set of *caps*, listed below. One
platform, Cantina, instead grades off an explicit Likelihood × Impact matrix.
That is the closest thing in the codebase to a classic severity grid:

| Impact (rows) / Likelihood (columns) | High | Medium | Low |
|---|---|---|---|
| **High** | Critical | High | Medium |
| **Medium** | High | Medium | Low |
| **Low** | Medium | Low | Informational |

Cantina's Impact axis seeds from `typicalSeverity` (Critical and High to high,
Medium to medium, else low), demoted one band for a single-user, bounded-loss
scope. Its Likelihood axis reads privileged to low, conditional to medium, and
permissionless to high, demoted to medium on low confidence.

## Calibration rules

- **Be consistent.** Two findings with the same impact and likelihood get the
  same severity, and you state the rubric you applied.
- **Generic caps** (`_apply_generic_caps`, every platform except Cantina, which
  grades straight off its grid to avoid double-counting the same signals):
  - low confidence caps Critical/High at Medium;
  - privileged access caps Critical/High at Medium;
  - single-user scope caps Critical at High.
- **No PoC, lone detector means not High.** Say what evidence would raise it.
- **Never inflate an unknown** into Medium or High. When uncertain, assign the
  lower band and list what would confirm the higher one.
- **Trusted-by-design vs trust bug.** Distinguish documented admin power from an
  unintended trust violation, and record trusted-admin assumptions so platform
  disputes are defensible.
- **Chain escalation** (`compute_chain_severity`, escalation ladder
  Low < Medium < High < Critical):
  - +1 step when a chain contains ≥ 2 Medium+ findings that touch shared
    state/funds;
  - straight to Critical when a conditional/privileged issue combines with
    permissionless fund loss;
  - no escalation for a lone finding or an all-Low chain.
  7C resolves each chain to one escalated representative, so a two-Medium
  chain surfaces as a single High rather than two (#1185).
- **Guardrail warnings** (7B.5, `calibrationWarnings`, meaning flags not auto-downgrades):
  privileged actor + Critical/High; `rounding` + High (quantify, may be
  sub-dust); DoS + Critical (check recovery / attacker cost); reentrancy + High
  with no quantified extraction; low confidence + Critical/High; no platform
  calibration; edge-case conditions + Critical/High; design issue + Critical/High;
  and a threat-model boundary/assumption crossing.
- **Edge-case re-grade** (7C.5): a `design-issue` that is documented and warns
  users becomes `documented-design`; edge-case conditions and warnings are
  attached to the finding for the auditor.

## Confidence vs severity

Confidence is a separate axis from severity. It measures how sure we are
that the finding is real, and `audit_core.confidence.compute_confidence` computes
it (#1301). It propagates and compounds across three independent evidence phases,
and it is a *prior* for severity rather than a substitute:

| Sub-score | Weight | Signals |
|---|---|---|
| **detection** | 0.40 | manual review base 0.55, single static detector 0.35, unknown 0.40; +0.10 per corroborating detector (max +0.30), cap 0.95 |
| **validation** | 0.40 | p5 reproduced / `dynamicallyConfirmed` = 1.00; a real PoC (file/command) = 0.80; p5 ran but could not reproduce = 0.20; else *unobserved* |
| **economic** | 0.20 | profitable = 0.90; assessed-and-unprofitable = 0.25; else *unobserved* |

The sub-scores compose through a weighted geometric mean, a bounded product
in which a weak phase drags the whole finding down, taken *over the phases
actually observed*. A missing phase is dropped from the mean rather than scored
as zero, so a finding is never punished because a phase did not run. Independent
phases scoring ≥ 0.70 each add a corroboration bonus of +0.06 per strong
phase beyond the first, capped at +0.18, so detector and fuzzer and
economics together beat any one alone.

Bands cut the calibrated `[0,1]` value at HIGH ≥ 0.66 and MEDIUM ≥ 0.40,
and everything else is low. The `CalibratedConfidence` record exposes `value`,
`band`, the three component scores, `overridden`, `flaggedForReview` (set when
the band is low, so the report routes the finding to review rather than shipping
it), and a human-readable `rationale`. An auditor override wins outright. It
is a float in `[0,1]`, or a band string where `high`=0.85, `medium`=0.50 and
`low`=0.25, read from `confidenceOverride` or `auditorConfidence`.

This model deliberately replaced three broken 7A signals: `bool(poc)` was always
True (#1179), `impactQuantified` fired on any digit (#1190), and test results
were ignored (#1263). Every consumer prefers the calibrated `band`, and falls
back to the coarse 7A.3 signal-count auto-score (high at ≥ 3 signals, medium at
2, low at ≤ 1) only when the calibrated value is absent.

**One precedence rule, one helper.** 7A.4, 7B.5 and 7C all resolve confidence
through `resolve_confidence(prep_finding)`. 7A.4 is the site that actually applies
the caps setting `suggestedSeverity`, and it used to read the coarse score
directly. A finding whose calibrated band was `low` but whose coarse score was
`medium` therefore had its cap declined and was graded Critical, and 7B.5 then
warned that the very same finding should probably be capped at Medium. The error
direction is what made it matter: an unreproduced, unprofitable, PoC-less finding
graded Critical is exactly what "never inflate an unknown" exists to prevent.
(#2214)

## Platform rubrics

7A.4 re-frames the internal grade into the target platform's conventions, so a
submission is graded the way the platform expects. The platform is read from
`scope.engagement.platform`, and an unknown platform falls through with only the
generic caps applied.

**The rubric tables are data.** `json/severity_rubrics.json` holds the
impact × likelihood matrix per platform, and the Cantina grid the engine grades
off derives from it. That gives one source of truth rather than two that can
drift, which they already had, by one cell. The data also carries only the tiers
a platform actually has: Code4rena and CodeHawks emit `QA` where the default
emits `Low`, and Sherlock emits `invalid`. (#2221)

**Sub-reporting-bar labels are not ladder labels.** `QA` (Code4rena/CodeHawks)
and `invalid` (Sherlock) sit *below* Informational..Critical, so the chain math
gives them no rank at all: they never count toward the "≥ 2 Medium+" escalation
rule, a chain of only such findings does not escalate, and the no-escalation path
*holds* the platform's label rather than re-deriving one from a rank. Otherwise,
two findings the rubric graded below the payout bar surfaced as a reported High.
The same rule makes an absent `chainedSeverity` "no escalation target" instead of
a Medium, which previously blanked a finding's grade outright. (#2213, #2217)

| Platform | Tier set | Rubric behaviour |
|---|---|---|
| **Code4rena** (`c4`) | High / Medium / QA | No Critical tier (top is High); no Low tier (sub-Medium becomes QA); non-direct-loss single-user High becomes Medium |
| **CodeHawks** | High / Medium / QA | Mirrors Code4rena (own rubric entry) |
| **Cantina** | full scale | Likelihood × Impact grid (7.3.4): bypasses the generic caps and grades straight off the [matrix](#the-ladder), read from `json/severity_rubrics.json` (#2074, wired in #2221) |
| **Sherlock** | High / Medium / invalid | No Low bucket: sub-Medium is invalid (non-payable); conditional-precondition caps at Medium; low-confidence Medium becomes invalid; enforces a loss floor (below) |
| **Immunefi** | full scale (impact-first) | Runnable PoC required for Critical/High (no PoC caps at Medium); scaled by funds-at-risk to a payout band (below) |
| **Private** | full scale | Map to client rubric; no severity change; informational notes expected |

7C then applies the destination label with `_PLATFORM_LABEL_MAP` so the
reported `severity` is the platform's own label (internal grade preserved in
`platformNotes` for traceability): Code4rena/CodeHawks map `critical→high`,
`low`/`informational→qa`; Sherlock maps `critical→high`, `low`/`informational→invalid`.
On an unresolved scope-vs-rubric platform conflict the difference is recorded but
no override is applied.

### Immunefi TVL to payout band (7B.7)

Immunefi is impact-first for *severity* but the *payout* scales with funds at
risk, floored/capped by the program's TVL tier. This annotates the expected
bounty band and never changes the severity value. Defaults (overridable via
`params["immunefi"]`):

| Severity | % of funds-at-risk | Published band (floor to cap) |
|---|---|---|
| Critical | 10% | $50K to $10M+ |
| High | 5% | $10K to $50K |
| Medium | 2% | $1K to $10K |
| Low | 0% | up to $1K |

The cap is scaled by a TVL tier (`<$1M` maps to ×0.02, `$1M–$100M` maps to
×0.20, `>$100M` maps to ×1.0). When no funds-at-risk magnitude is known
anywhere, it degrades gracefully and emits no band.

### Sherlock strict-Medium loss floor (7C, doc 7.3.3)

Sherlock invalidates a correct finding whose loss is too small. A finding must
clear both a relative and an absolute floor to grade Medium; High requires
the higher floor (defaults, overridable via `params["sherlock"]`):

| Grade | Relative floor (% of affected funds / TVL) | Absolute floor |
|---|---|---|
| Medium | ≥ 0.01% | ≥ $10 |
| High | ≥ 1% | ≥ $10 |

A Medium/High that fails the Medium floor becomes `invalid`; a High that clears
Medium but fails the High floor becomes `medium`. The floor is applied only
when the loss magnitude is known. An unknown magnitude is left untouched, not
invalidated (#1189).

## Duplicate likelihood

7A.5 scores each finding's chance of being a known duplicate against the
historical-findings corpus, the other in-scope findings, and the cross-engagement
known-issue store (bands: high ≥ 0.6 / medium ≥ 0.35 / low ≥ 0.15 / none). A
prior-engagement recurrence additionally seeds a suggested remediation. This
frames dispute material for the report, it does not move severity.

The cross-engagement half needs a prior engagement's findings to compare against,
and both entry points now supply them: `severity-prep --prior-findings <past
triaged-findings.json | report.json> [--engagement <label>]`, or the MCP
`severity_prep` tool's `prior_findings` / `engagement` parameters (which also
resolve `<output-dir>/prior/triaged-findings.json` by convention and degrade to
none when absent). Without an input, `matchSource == "prior-engagement"` and
`priorEngagementRef` stay unreachable, which is what they were before #2222,
while this page described the feature as live.

## Tools & subagent

The `severity-analyst` subagent (`.claude/agents/severity-analyst.md`, tools
`Read, Grep, Glob, Agent, mcp__audit-core`) is the Phase-7 lead: it calibrates
impact × likelihood for every confirmed finding using this model and the
economic/PoC evidence from earlier phases, and fans out to the
`dedup-dispute-analyst` specialist to deduplicate, score duplicate-likelihood,
and prepare dispute material for trusted-admin / out-of-scope claims before
grading.

**Output.** Per finding: severity, confidence, the impact/likelihood reasoning
in a sentence or two, and the single biggest factor that would move it up or
down, written to `triaged-findings.json`.
