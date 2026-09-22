# Subagents & slash commands (the specialist team)

The exhaustive catalog of the 40 subagents in `.claude/agents/` and the 19 slash
commands in `.claude/commands/`. This is the companion reference to the
per-phase overview in [Claude Code](claude-code.md#subagents-40-a-specialist-team-per-phase).
Read that first for the shape, then use this file for the full roster, the roles
and the tool scoping. For what each phase *does*, see [phases](phases.md). For
the tools the agents call, see the [tool surface](tool-surface.md).

## The lead-to-specialist model

`audit-core`'s reasoning layer is not the framework. It is these agents. Each of
the 11 pipeline phases (p0…p10) has a lead subagent that:

1. is invoked by the phase's slash command, which first calls `set_phase("pN")`
   to narrow the visible tool surface to that phase,
2. **fans out** to its domain specialists, in parallel where their work is
   independent, each running in its own isolated context, and
3. **synthesizes** their concise returns into the phase artifact under
   `audit-output/pN_*/`.

Only the leads hold the subagent-spawn tool (`Agent`), and that is what lets
them fan out. **Specialists are least-privilege.** Each gets its phase's
`audit-core` tools plus read and search (`Read`/`Grep`/`Glob`, and sometimes
`Bash`), and nothing else: no external MCP servers, no on-chain or GitHub write,
and no `Edit`/`Write` unless the agent authors code, as the p5 and p6 harness and
PoC builders do. You can invoke any specialist directly, not only through its
lead.

**Reading the tables.** Every agent has `Read`/`Grep`/`Glob` for read and search.
The *Key tools* column lists what each adds on top: `Agent` means it fans out to
specialists, `mcp__audit-core` means the phase's full tool surface after
`set_phase`, and a named `mcp__audit-core__*` tool means the specialist is scoped
to a specific few. `Bash` is called out where present, and leads are marked ★.

---

## p0: Scoping

Establish engagement ground truth (the in-scope and out-of-scope surface, the
upgrade and trust model, and provenance) before any analysis. Command: `/scope`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `scope-analyst` | Lead: effective scope surface, upgrade/trust model, provenance integrity, where to concentrate effort | `Agent`, `mcp__audit-core`, `Bash` |
| `provenance-analyst` | Commit integrity, dependency pinning, build reproducibility, deployed-bytecode match: how far the source can be trusted | `Bash` |

## p1: Fingerprinting

Synthesize the recon into a risk-oriented system map covering framework, ERCs,
actors, value flow, dependencies and the source skeleton. Command: `/fingerprint`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `fingerprint-analyst` | Lead: fuses the recon into "what it is, who can do what, where value moves, what to read first" | `Agent`, `mcp__audit-core`, `Bash` |
| `value-flow-analyst` | Custody, token handling, fees, MEV/slippage surface; token weirdness the system must tolerate | read/search |
| `access-model-analyst` | Roles, privileges, trusted computing base; which privileged paths touch value/upgrades | read/search |
| `dependency-analyst` | External deps + the protocols/versions composed with; version-specific integration hazards | `Bash` |
| `fork-lineage-analyst` | Detect canonical upstream, rank the modified code: "the bug lives in the diff" | `fork_delta`, `similarity_fingerprint`, `surface_scan` |

## p2: Threat modeling

Derive trust boundaries, invariants, attack trees, and risk-prioritized review
lanes. Command: `/threat-model`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `threat-modeler` | Lead: synthesizes boundaries/invariants/trees into the review lanes that drive p3 to p4 | `Agent`, `mcp__audit-core` |
| `trust-boundary-mapper` | Every point where control/data crosses a trust boundary + the assumption each rests on | read/search |
| `invariant-deriver` | The concrete, checkable properties the protocol must always hold; flags which are untested | read/search |
| `attack-tree-builder` | Decompose each high-value objective into sub-goals and leaf preconditions, ranked plausibility × impact | read/search |

## p3: Automated triage

Separate true positives from static-analyzer noise, cross-reference against the
threat model, order the review queue. Command: `/triage`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `triage-analyst` | Lead: filters `static-analysis.json` true-positives from noise after the analyzers/`*-scan` producers run | `Agent`, `mcp__audit-core`, `Bash` |
| `threat-xref-prioritizer` | Cross-reference the survivors against the threat model into a risk-ordered manual-review queue | read/search |

## p4: Manual review

Human-in-the-loop review across ten bug-class lanes; record confirmed findings.
Command: `/review`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `manual-reviewer` | Lead: reads prioritized loci, checks each invariant by hand, fans out the 10 lanes, dedups/consolidates | `Agent`, `mcp__audit-core` |
| `access-control-reviewer` | Missing/incorrect auth checks, privilege escalation, unprotected init, role confusion | finding-recording ¹ |
| `accounting-reviewer` | Share/asset math: rounding direction, precision loss, inflation attacks, fee math | finding-recording ¹ |
| `oracle-pricing-reviewer` | Price manipulation, stale/bounds checks, sequencer/decimals issues | finding-recording ¹ |
| `reentrancy-composition-reviewer` | Reentrancy (classic, read-only, cross-fn/contract) and unsafe callbacks | finding-recording ¹ |
| `upgradeability-reviewer` | Storage-layout collisions, uninitialized implementations, unsafe delegatecall | finding-recording ¹ |
| `cross-chain-reviewer` | Bridge/messaging replay, trusted-remote misconfig, decimals mismatch; L2 address aliasing, cross-domain messenger trust, retryable tickets | finding-recording ¹ |
| `mev-ordering-reviewer` | Front-running, sandwich, ordering dependence: missing slippage/deadline, unprotected liquidations, commit-reveal gaps | finding-recording ¹ |
| `business-logic-reviewer` | Protocol-specific spec-vs-impl gaps, state-machine errors, edge cases no generic detector catches | finding-recording ¹ |
| `spec-conformance-reviewer` | Implementation vs the reconstructed intended policy (`p2_threat_modeling/expected-policies.json`): wrong reward basis, loss allocation, fee routing, access intent | finding-recording ¹ + `business_logic_review` |
| `account-abstraction-reviewer` | **Conditional** (AA surface only): ERC-4337 paymaster drain economics and EntryPoint deposit/stake accounting, ERC-6900/7579 module install order, validator/hook composition and storage namespacing, EIP-7702 delegation lifecycle, Safe module wiring. The semantic residue the six AA detectors cannot reach | finding-recording ¹ |

¹ Each lane shares the same recording tools: `add_finding`, `add_suspicious_site`,
`promote_to_exploit_candidate`, `add_untested_invariant`.

## p5: Dynamic analysis

Turn invariants into runnable harnesses; drive fuzzers/provers; triage
counterexamples. Command: `/dynamic`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `dynamic-analyst` | Lead: harness engineer runs first, then fans out the drivers in parallel; triages counterexamples into findings | `Agent`, `mcp__audit-core`, `Bash`, `Edit`, `Write` |
| `invariant-harness-engineer` | Derived invariants become a compiling, runnable Foundry invariant suite with realistic handlers and adversarial mocks | `gen_invariants`, `Bash`, `Edit`, `Write` |
| `fuzzing-engineer` | Echidna/Medusa/Foundry invariant campaigns; tune, triage counterexamples | `test_workspace`, `test_results`, `Bash` |
| `formal-verifier` | Halmos/SMTChecker/Certora/Scribble on critical properties; interpret proofs/counterexamples | `halmos_check`, `certora_prep`, `scribble_arm`, `formal_verify`, `smtcheck` (p3-gated, for a targeted re-run), `Bash` |
| `mutation-coverage-analyst` | Mutation testing, coverage gaps, gas-DoS, fork testing, so "green" ≠ "unaudited-but-passing" | `mutation_test`, `gas_dos_test`, `fork_test`, `coverage_analysis`, `Bash` |

## p6: Exploit development

Confirmed findings become compiling PoCs, multi-step chains, and a profitability
verdict. Command: `/exploit`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `exploit-dev` | Lead: completes scaffolds, composes chains, runs the economic model, producing the validated-findings set | `Agent`, `mcp__audit-core`, `Bash`, `Edit`, `Write` |
| `poc-author` | Complete the scaffolds into compiling, running PoCs that demonstrate each exploit condition | `exploit_prep`, `exploit_validation`, `Bash`, `Edit`, `Write` |
| `exploit-chain-composer` | Combine findings into multi-step chains reaching larger impact than any single finding | `exploit_chains`, `Bash` |
| `economic-viability-modeler` | Whether the attack is net-profitable: attacker capital, flash-loan availability, gas/MEV cost, net profit | `economic_modeling`, `profitability_ledger` |

## p7: Severity calibration

Assign a defensible, consistent severity (impact × likelihood) to each confirmed
finding. Command: `/severity`. Rubric: [severity-model.md](severity-model.md).

| Agent | Role | Key tools |
|---|---|---|
| ★ `severity-analyst` | Lead: calibrates severity using the audit-core model and the economic/PoC evidence from earlier phases | `Agent`, `mcp__audit-core` |
| `dedup-dispute-analyst` | Deduplicate, score duplicate-likelihood vs known issues, prepare dispute material for trusted-admin / out-of-scope claims | read/search |

## p8: Reporting

Assemble the client-ready report; scrub secrets before anything leaves the
machine. Command: `/report`. Template/tone: [reporting.md](reporting.md).

| Agent | Role | Key tools |
|---|---|---|
| ★ `report-writer` | Lead: executive summary, per-finding write-ups (impact/root-cause/PoC/remediation), calibrated severity table | `Agent`, `mcp__audit-core`, `Bash` |
| `disclosure-redaction-reviewer` | Scrub outward-facing output of secrets; plan responsible disclosure / embargo | `disclosure`, `Bash` |

## p9: Remediation

Verify fixes on a fix-branch resolve each finding's root cause without
regressions. Command: `/remediate`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `remediation-verifier` | Lead: confirms each fix resolves root cause, introduces no regressions/new bugs, and is upgrade-safe | `Agent`, `mcp__audit-core`, `Bash` |
| `regression-upgrade-safety-reviewer` | Read the fix diff adversarially: new bugs the fix introduces, storage-layout / upgrade-safety breaks | `remediation_check`, `Bash` |

## p10: Monitoring

Post-deployment monitor set, IR runbook, continuous re-audit triggers. Command:
`/monitor`.

| Agent | Role | Key tools |
|---|---|---|
| ★ `monitoring-engineer` | Lead: designs monitors, IR runbook, and re-audit triggers; consolidates into `monitoring.json` | `Agent`, `mcp__audit-core`, `Bash` |
| `ir-runbook-engineer` | IR runbook: pause drill, escalation tree, war-room procedure, pre-simulated on-chain responses | `monitor_scaffold` |
| `reaudit-trigger-analyst` | Continuous diff-detection against the audited baseline; classify each on-chain change into a re-scope decision | `reaudit_delta`, `Bash` |

## Cross-cutting

None. All 40 subagents map to a phase (p0 to p10). The cross-cutting *slash
commands* below call `audit-core` tools directly rather than a dedicated
specialist. The exception is `/pack-audit`, which reuses the p7 to p10 leads
`severity-analyst` and `report-writer` after bridging a non-EVM pack's findings.

---

## Slash commands (19)

Twelve per-phase commands (one per phase, plus the `/audit` orchestrator)
and seven cross-cutting commands. Each per-phase command opens with
`set_phase("pN")` to narrow the tool surface, then delegates to that phase's lead
subagent. `/audit` orchestrates the whole p0-to-p10 sequence, delegating to each lead
in turn and making adaptive decisions between phases. See [phases](phases.md) for
the per-phase playbooks.

### Per-phase (12)

| Command | Phase | Delegates to |
|---|---|---|
| `/audit <repo>` | 0 to 10 | Orchestrates all phases: every lead in sequence (adaptive) |
| `/scope <repo>` | 0 | `scope-analyst` |
| `/fingerprint <repo>` | 1 | `fingerprint-analyst` |
| `/threat-model <repo>` | 2 | `threat-modeler` |
| `/triage <repo>` | 3 | `triage-analyst` |
| `/review <repo>` | 4 | `manual-reviewer` (then `severity-analyst`) |
| `/dynamic <repo>` | 5 | `dynamic-analyst` |
| `/exploit <repo>` | 6 | `exploit-dev` |
| `/severity <repo>` | 7 | `severity-analyst` |
| `/report <repo>` | 8 | `report-writer` (calibration via `severity-analyst`) |
| `/remediate <repo> [fix-branch]` | 9 | `remediation-verifier` |
| `/monitor <repo>` | 10 | `monitoring-engineer` |

### Cross-cutting (7)

| Command | Phase | What it delegates to |
|---|---|---|
| `/deploy-audit <repo> [competition-url] [--ref ref] [--worker worker-01]` | infrastructure | Reserves an existing GCP Spot worker, stages immutable audit-core/target revisions on persistent storage, and starts the full `/audit` pipeline in headless Claude Code |
| `/pack-audit <ecosystem> <repo>` | non-EVM | Pack `<pack>-*` CLI, then `pack_bridge`, then reused p7 to p10 (`severity-analyst`, `report-writer`); see [ecosystem-packs.md](ecosystem-packs.md) |
| `/doctor` | none | `tools_report` (installed-tool ✓/✗ table by phase) |
| `/fork-delta <repo>` | p1 | `fork_delta` (fork-base detection + modified-code ranking) |
| `/review-diff <repo> <base> [head]` | none | `review_diff` (curated detectors over a diff's changed Solidity + reverse-import closure, hunk-anchored) |
| `/sarif <repo>` | none | `export_sarif` (findings to SARIF 2.1.0) |
| `/validate <repo>` | none | `validate` (artifact schemas + cross-phase integrity) |

---

## Notes on tool scoping

- **Least-privilege is capability-scoping, not a token optimization.** MCP tool
  schemas load on demand, so an unused tool was never in a subagent's prompt
  prefix. Restricting `tools:` bounds what an agent *can do*, which buys safety
  and focus, but it does not change context cost. The token lever is fanning out
  the reading-heavy work into isolated contexts that return a concise synthesis.
- **Effort tiers.** Procedural specialists run at `effort: medium`. The p4
  bug-hunting review lanes keep full reasoning, so do not downgrade those.
- **Nested fan-out**, where a lead spawns specialists, requires the `Agent` tool,
  which only leads hold. The per-phase `set_phase("pN")` gate keeps each lead's
  and specialist's `mcp__audit-core` surface scoped to the phase in play.
