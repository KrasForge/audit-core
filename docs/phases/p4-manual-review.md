# Phase 4: Manual review

The core auditing work: read the prioritised loci, verify each threat-model invariant by hand, hunt
the business-logic and composition bugs no generic detector catches, and record confirmed findings
with evidence. This is where 40-60% of an audit's effort lives, where the pipeline stops
pre-computing and *you*, the reasoning layer, do the reviewing.

**Position:** after [p3](p3-automated-triage.md), before [p5](p5-dynamic-analysis.md)

## What it does

Phases 0-3 narrowed the surface: p0 fixed scope, p1 mapped value flow and emitted the source
`skeleton`, p2 derived the checkable invariants and the risk-ordered review lanes, p3 deduped the
static-analyzer output into a FP-classified review queue. Phase 4 is the human-in-the-loop pass
that consumes all of that and turns it into confirmed findings:

- **Read the prioritised loci.** Start on `skeleton.md` (every signature, bodies elided) to
  navigate; open a full function body from the real source only where a lane sends you.
- **Verify each invariant by hand.** For every invariant the threat model lists, trace whether the
  code actually preserves it across *every* state-mutating path. A broken invariant is a finding;
  one you cannot test statically becomes an *untested invariant* handed to p5.
- **Hunt logic & composition bugs.** Accounting/share math, rounding direction, sequencing, access
  on every value-moving function, reentrancy (classic / read-only / cross-function), callback
  assumptions, oracle manipulability, token weirdness, upgrade/storage safety, the case the happy
  path ignores.
- **Record with evidence.** Nothing lives only in your head: every confirmed bug, every unproven
  lead, and every invariant you couldn't check goes into a typed artifact via the recorder tools.

The framework makes **no generative-model call** here. The 4A and 4B tiers pre-compute review scaffolding
and leave every finding cell blank for you to fill by reading code. The optional finding-proposal
handshake turns that blank-page work into review-and-confirm, without ever auto-confirming
anything.

## Inputs

Phase 4 is downstream-heavy. It consumes the whole prior chain, then reads the actual source:

- **p2 review lanes & invariants**, the risk-ordered lanes in
  `p2_threat_modeling/threat-model.json` (built by `review_planning`) and the concrete, checkable
  properties in `p2_threat_modeling/invariants.json`. The lanes *are* the plan this phase executes.
- **p3 triaged queue**, the deduped, FP-classified survivors in `p3_automated_triage/triage.json`,
  each citing a real `file:line`, cross-referenced against the threat model.
- **p1 map**, `p1_fingerprinting/skeleton.md` (orient here first) plus `attack-surface.json`
  (lifecycle states, async boundaries), `value-flow.json`, and `actors.json`.
- **The source itself**, opened at the specific loci the plan and the 4A/4B scaffolds point you to.

Run `/threat-model` and `/triage` first if their artifacts are absent. Without the review plan,
Phase 4 degrades to reading the whole codebase blind.

## Methodology

Two deterministic pre-computation tiers, then the human review across ten lanes, then recording.

1. **Automated review prep (4A)** (`review_prep`). Pre-computes review scaffolding: transfer sites
   (`rg` for token/ETH moves), auth surface (Slither), dependency CVEs (`npm audit` / `osv-scanner`
   / `cargo audit`), upgrade-safety (`slither-check-upgradeability`), gas/DoS patterns, plus
   risk-ordered `synthesisLeads`, the auditor's work queue. Writes `review-prep.json`.
2. **Semi-automated review (4B)** (`review_workspace`). Tool-assisted output needing triage:
   accounting equations to verify, differential-review targets, MEV surface, coverage gaps, fuzz
   scaffolds (handed to p5), the 12-objective × top-risk-contract `attackChecklist`, and an embedded
   cross-contract accounting flow report. Writes `review-workspace.json`.
3. **Focused lane passes.** `business_logic_review` (4.15) diffs each reconstructed flow across
   preconditions, state transitions, postconditions and events, producing an
   `enforced`/`unenforced` item per flow. `lifecycle_review` (4.6) ranks state-machine review over
   the fingerprinted states (a function reachable in the wrong state; a state you can enter but
   never leave). `async_composition` (4.8) turns async boundaries into a ranked lane, each with its
   hazard, cross-gap invariant, and reviewer prompt.
4. **Surface sweep** (`surface_sweep`). Enumerates every downstream consequence of each
   attacker-controlled / privileged entrypoint, flagging the `multiConsequence` ones: the
   completeness map that stops a single flagship finding from leaving the rest of an
   entrypoint's reachable effects unreviewed. Writes `surface-sweep.json`.

**The ten review lanes.** The reading itself is organised by bug class, highest risk first:
**access-control** (auth, privilege escalation, unprotected `init`), **accounting** (share/asset
math, rounding, inflation, fees), **oracle/pricing** (spot-price manipulation, staleness/bounds),
**reentrancy/composition** (classic / read-only / cross-fn, callbacks), **upgradeability**
(storage collisions, uninitialized impls, `delegatecall`), **cross-chain** (replay, trusted-remote
misconfig, L2 semantics), **MEV/ordering** (front-run, sandwich, slippage/deadline),
**business-logic** (spec-vs-impl gaps, state-machine errors), **spec-conformance**
(implementation vs the reconstructed intended policy in `expected-policies.json`, the wrong
reward basis / loss allocation / fee routing, code that is self-consistent but implements the
wrong policy), and **account-abstraction** (ERC-4337 paymaster drain economics and EntryPoint
deposit/stake accounting, ERC-6900/7579 module install order and storage namespacing, EIP-7702
delegation lifecycle, Safe module wiring). Each maps to a lane specialist (see below).

**Two lanes are conditional**, and their applicability is decided by the briefing rather than by
taste: **cross-chain** on a bridge / messaging / OApp surface, **account-abstraction** on an
ERC-4337 / ERC-6900 / ERC-7579 / EIP-7702 / Safe-module surface. `lane-briefing.json` emits a
`laneBriefings[]` entry for every lane in `summary.lanesRoutable`, so a lane with `leadCount: 0`
carries the `reason` it is empty and that *is* the recorded N/A. A lane with no entry at all is a
wiring hole, not a clean target. (#3396, #3397)

**Recording. Nothing lives only in your head.** Every observation goes into a typed artifact,
idempotently (an MCP retry or lane re-run upserts in place, never duplicates):

- `add_finding` writes `findings.json` (default `status="open"`), a confirmed bug with `file:line`,
  the invariant/logic it breaks, and `needsPoc` / `needsFuzz` / `needsFormal` routing flags.
- `add_suspicious_site` writes `suspicious-sites.json`, a lead you *cannot* yet turn into a concrete
  failure story. Record it to revisit; do not inflate it into a confirmed finding.
- `promote_to_exploit_candidate` writes `exploit-candidates.json`, handing a finding to p6 for PoC
  work.
- `add_untested_invariant` writes `untested-invariants.json`, a property you couldn't check by hand.
  Carry its `expression` (the Solidity form) whenever you can: that is the only shape Phase 5 can
  fuzz, and without it the property is listed rather than checked;
  handed to p5 to make executable.

**The finding-proposal author-then-apply loop** (optional, no framework LLM call) turns blank-page
work into review-and-confirm in two deterministic steps around your reasoning:
`prepare_finding_proposals` marshals the 4A leads + relevant 4B checklist cells into ordered
*tasks* (code target + objective + context + the `Finding` schema), then **you** read the source
and return proposed findings, then `apply_finding_proposals` writes each into `findings.json` as
`status="proposed"`, **fill-empty-only, never overwriting a finding the auditor already confirmed**
at that site. It raises recall; the confirm/reject judgement and novel-bug discovery stay human.

## Tools

The p4 MCP tool group (snake_case) mirrors the CLI subcommands (kebab-case). See the
[MCP reference](../mcp-reference.md) and [CLI reference](../cli-reference.md) for the full surface.

| Tool | What it does |
|---|---|
| `review_prep` | 4A: transfer sites, auth surface, dependency CVEs, upgrade-safety & gas checks, writes `review-prep.json` |
| `review_workspace` | 4B: accounting equations, diff targets, MEV surface, fuzz scaffolds, cross-contract accounting, writes `review-workspace.json` |
| `surface_sweep` | 4: every downstream consequence per attacker-controlled/privileged entrypoint, `multiConsequence`-flagged, writes `surface-sweep.json` |
| `lane_briefing` | 4: each lane's slice of the target, every lead carrying the `file:line` that produced it, writes `lane-briefing.json`. A lane with no lead means no matching structure was found, not a skipped briefing |
| `lane_convergence` | 4: clusters findings several lanes reached independently, writes `lane-convergence.json`, so agreement is visible instead of arriving as duplicates |
| `merge_lane_shards` | 4.18: folds every per-lane shard into the shared p4 artefacts as the single writer, writes `lane-shard-merge.json`. Run it once after a **distributed** fan-out (lanes in separate containers), where the per-host `artifact_lock` serialises nothing (#3330) |
| `business_logic_review` | 4.15: per-flow spec-conformance (`enforced`/`unenforced`) review lane, writes `business-logic-review.json` |
| `lifecycle_review` | 4.6: ranked lifecycle-state review lane, writes `lifecycle-review.json` |
| `async_composition` | 4.8: ranked async-composition review lane, writes `async-composition.json` |
| `add_finding` | Record a confirmed manual finding, writes `findings.json` |
| `add_suspicious_site` | Record a not-yet-confirmed locus to revisit, writes `suspicious-sites.json` |
| `promote_to_exploit_candidate` | Promote a finding to a p6 PoC candidate, writes `exploit-candidates.json` |
| `add_untested_invariant` | Record an invariant for p5 to make executable, writes `untested-invariants.json` |
| `prepare_untested_invariant_expressions` | 4C: one authoring task per recorded invariant that has no `expression` yet (no LLM call) |
| `apply_untested_invariant_expressions` | 4C: write the expressions you authored back onto `untested-invariants.json` |
| `prepare_finding_proposals` | Prepare finding-proposal tasks from the review queue (prepare step) |
| `apply_finding_proposals` | Fold your proposed findings into `findings.json` as `status=proposed` (apply step) |

CLI aliases: `rwp`, `rws`, `ssw`, `blr`, `lcr`, `ac`, `adf`, `ass`, `prc`, `aui`, `fpp`, `fpa`.

## Outputs

All artifacts land under `audit-output/p4_manual_review/` as `.json` (+ rendered `.md`). See
[artifacts](../artifacts.md) for the full schema of every file.

| File | Class | Purpose |
|---|---|---|
| `findings.json` | `ManualFindings` | The finding ledger consolidated across every review lane (evidence, `file:line`, routing flags) |
| `business-logic-review.json` | `BusinessLogicReview` | Per-flow spec-conformance items + invariant/drift/flow counts |
| `lifecycle-review.json` | `LifecycleReview` | Ranked lifecycle-state review items + `stateCount` |
| `async-composition.json` | `AsyncCompositionReview` | Ranked async-boundary review items + `boundaryCount` |
| `suspicious-sites.json` | `SuspiciousSites` | Not-yet-confirmed loci to revisit |
| `exploit-candidates.json` | `ReviewExploitCandidates` | Findings promoted for p6 PoC work |
| `untested-invariants.json` | `UntestedInvariants` | Invariants handed to p5 dynamic testing |
| `review-prep.json` | `ReviewPrep` | 4A scaffolding: transfer sites, auth surface, CVEs, upgrade/gas, synthesis leads |
| `review-workspace.json` | `ReviewWorkspace` | 4B scaffolding: accounting equations, MEV surface, fuzz scaffolds, attack checklist, embedded cross-contract accounting |
| `surface-sweep.json` | `SurfaceSweep` | Per-entrypoint consequence map: `entrypoints`, `entrypointCount`, `multiConsequenceCount` |
| `finding-proposal-tasks.json` | `FindingProposalTasks` | The prepared author-then-apply task queue (`prepare` step) |
| `finding-proposals-applied.json` | `FindingProposalApplyResult` | Per-run apply audit trail (added / skipped) |

The ledger is the auditor's work product: the recorders write atomically and refuse to overwrite a
corrupt `findings.json` (backing it up to `.corrupt`) rather than silently rebuild from empty.

## Subagent team

Delegate the reading-heavy review to the p4 team so the main thread stays lean. See
[subagents](../subagents.md) for each brief and its least-privilege tool scope.

| Agent | Role |
|---|---|
| ★ `manual-reviewer` | **Lead**: reads the prioritised loci, checks each invariant by hand, fans out the 10 lanes **in parallel**, then dedups and consolidates |
| `access-control-reviewer` | Missing/incorrect auth, privilege escalation, unprotected init, role confusion |
| `accounting-reviewer` | Share/asset math: rounding direction, precision loss, inflation attacks, fee math |
| `oracle-pricing-reviewer` | Price manipulation, stale/bounds checks, sequencer/decimals issues |
| `reentrancy-composition-reviewer` | Reentrancy (classic / read-only / cross-fn) and unsafe callbacks |
| `upgradeability-reviewer` | Storage-layout collisions, uninitialized implementations, unsafe `delegatecall` |
| `cross-chain-reviewer` | Bridge/messaging replay, trusted-remote misconfig, decimals mismatch; L2 semantics |
| `mev-ordering-reviewer` | Front-running, sandwich, ordering dependence: slippage/deadline, liquidations |
| `business-logic-reviewer` | Protocol-specific spec-vs-impl gaps, state-machine errors, edge cases |
| `spec-conformance-reviewer` | Implementation vs the reconstructed intended policy (`p2_threat_modeling/expected-policies.json`): wrong reward basis, loss allocation, fee routing, access intent |
| `account-abstraction-reviewer` | **Conditional** (AA surface only): ERC-4337 paymaster drain economics, ERC-6900/7579 module composition and storage namespacing, EIP-7702 delegation lifecycle, Safe module wiring |

Each lane specialist is least-privilege. It gets its phase's finding-recorder tools
(`add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`,
`add_untested_invariant`) plus read and search, and nothing else. `spec-conformance-reviewer`
additionally holds `business_logic_review`, the producer of the per-flow `enforced`/`unenforced` items its lane reads. The bug-hunting lanes
**keep full reasoning effort.** Do not downgrade them to
the procedural `effort: medium` tier; the depth *is* the value here. The lead recommends `/dynamic`
(fuzz the untested invariants) or `/exploit` (build PoCs) next.

## Running it

The `/review <repo>` slash command starts `set_phase("p4")` to narrow the visible tool surface, then
delegates the review to `manual-reviewer` (and severity calibration to `severity-analyst`):

```
/review ./target-protocol
```

Equivalent CLI / MCP surface. Pre-compute, then record what you confirm:

```bash
# CLI
audit-core review-prep ./target-protocol          # 4A
audit-core review-workspace ./target-protocol      # 4B
audit-core add-finding ./target-protocol \
  --title "Withdraw rounds shares up, draining the vault" \
  --severity High --file src/Vault.sol --line 214 \
  --description "convertToShares rounds up on redeem; repeated dust redeems mint 1 wei of assets each"
```

```
# MCP (Claude Code)
set_phase("p4")
review_prep(repo="./target-protocol")
review_workspace(repo="./target-protocol")
add_finding(repo="./target-protocol", title="…", severity="High",
            file="src/Vault.sol", line=214, description="…", needsPoc=True)
```

Read the review scaffolding after 4A/4B; with terse returns on (default in this repo) read the full
artifact via its `audit://<name>` resource only when you need field-level detail.

## What good looks like

- **Confirmed findings carry a concrete failure story**, inputs/state to wrong outcome, with
  `file:line` evidence and the invariant or spec clause each breaks. Not a generic detector hit: if
  you cannot construct the story, it is a `suspicious-site`, not a finding.
- **The bugs tools miss are surfaced here**, the business-logic, accounting, access-control, and
  composition errors a faithful-but-wrong implementation hides.
- **Depth on the high-value lanes** (value-moving, privileged, and externally-composed paths read
  end to end) over shallow coverage of everything, with what you did **not** reach said plainly.

## Gotchas

- **A finding needs a concrete failure story**, not a category label. Inputs/state to wrong outcome,
  reproducible on paper. If you cannot build one, `add_suspicious_site` and move on. Do not launder a
  lead into a confirmed High.
- **Orient on the skeleton; open full bodies only where a lane sends you.** Reading every contract
  top-to-bottom burns the token budget the pipeline exists to save. Always cite `file:line`.
- **Proposals never overwrite confirmed work.** `apply_finding_proposals` writes `status="proposed"`
  and is fill-empty-only. Anything you have touched (any other status) is skipped. Proposals raise
  recall; they do not auto-confirm.
- **`suspicious-site` ≠ finding.** Keep them separate: the report and severity phases treat a
  confirmed finding and an unproven lead very differently.
- **Trusted-by-design vs trust bug.** A privileged admin action is not a finding just because it is
  powerful. Check p2's trusted-admin assumptions first, so p7 can dispute bounty claims. And **say
  what you did not get to**: a silent "no findings" over unread code is worse than an honest gap note.

## See also

- [Phase 3: Automated triage](p3-automated-triage.md), the prior phase; produces the triaged review queue
- [Phase 5: Dynamic analysis](p5-dynamic-analysis.md), consumes the untested invariants and fuzz scaffolds
- [The playbook](../phases.md), the p4 section and the full 11-phase overview
- [MCP reference](../mcp-reference.md), [CLI reference](../cli-reference.md), the complete p4 tool surface
- [Artifacts](../artifacts.md), schemas for every file this phase reads and writes
- [Subagents](../subagents.md), the `manual-reviewer` lead and the ten review-lane specialists
