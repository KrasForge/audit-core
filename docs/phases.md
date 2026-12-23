# The 11-phase playbook

`audit-core` runs an **11-phase smart-contract security pipeline** (p0 to p10). Every
phase writes typed JSON artifacts under `audit-output/p{N}_{phase}/`, and later phases
consume the earlier ones, so the pipeline is a data chain rather than a set of
independent tools. This is the consolidated playbook that the Claude Code slash commands
and subagents follow. Consult it when you need the exhaustive tool set for a phase,
because the commands name only the load-bearing tools. For the full tool schemas,
artifact shapes, subagent roster and configuration knobs that this playbook only points
at, follow its companion references: the [MCP reference](mcp-reference.md),
[CLI reference](cli-reference.md), [artifacts](artifacts.md), [subagents](subagents.md),
[configuration](configuration.md) and [glossary](glossary.md).

| Phase | Name | Command | Lead subagent | Headline artifact |
|---|---|---|---|---|
| p0 | Scoping | `/scope` | `scope-analyst` | `scope.json`, `provenance.json` |
| p1 | Fingerprinting | `/fingerprint` | `fingerprint-analyst` | `fingerprint.json`, `skeleton.md` |
| p2 | Threat modeling | `/threat-model` | `threat-modeler` | `threat-model.json`, `invariants.json` |
| p3 | Automated triage | `/triage` | `triage-analyst` | `static-analysis.json`, `triage.json` |
| p4 | Manual review | `/review` | `manual-reviewer` | `findings.json` |
| p5 | Dynamic analysis | `/dynamic` | `dynamic-analyst` | `test-results.json` |
| p6 | Exploit development | `/exploit` | `exploit-dev` | `validated-findings.json` |
| p7 | Severity triage | `/severity` | `severity-analyst` | `triaged-findings.json` |
| p8 | Reporting | `/report` | `report-writer` | `report.json` (+ `.md`/`.html`) |
| p9 | Remediation | `/remediate` | `remediation-verifier` | `remediation.json` |
| p10 | Monitoring | `/monitor` | `monitoring-engineer` | `monitoring.json`, `reaudit-delta.json` |

**Per-phase deep dives.** Each phase has a full companion page covering methodology,
the complete tool and artifact set, the subagent team and the gotchas:
[p0 Scoping](phases/p0-scoping.md), [p1 Fingerprinting](phases/p1-fingerprinting.md),
[p2 Threat modeling](phases/p2-threat-modeling.md), [p3 Automated triage](phases/p3-automated-triage.md),
[p4 Manual review](phases/p4-manual-review.md), [p5 Dynamic analysis](phases/p5-dynamic-analysis.md),
[p6 Exploit development](phases/p6-exploit-development.md), [p7 Severity triage](phases/p7-severity-triage.md),
[p8 Reporting](phases/p8-reporting.md), [p9 Remediation](phases/p9-remediation.md),
[p10 Monitoring](phases/p10-monitoring.md).

The framework makes no generative-model calls. The agent (you) is the reasoning layer that
sequences the tools and interprets the artifacts. The surface is large: 278 MCP tools
and 277 core CLI subcommands, plus those of the 12 non-EVM packs in `audit-packs`, including 74
source-level `*_scan` detectors. Do not enumerate it. Pick by phase.

## Reading conventions

- **MCP vs CLI names.** The tool names below are the MCP names
  (`mcp__audit-core__<name>`, underscored). Each has a matching CLI subcommand with
  hyphens: `scan_all` maps to `audit-core scan-all`, and `scope_recon` maps to
  `audit-core scope-recon`.
- **Phase gating (keep the surface small).** The server tags every tool by phase. Call
  **`set_phase("pN")`** (`p0`..`p10`, `core`, or `all`) to narrow the visible set to the
  phase you are in. The `core` group of control and cross-phase utilities is always on.
  Nothing is ever removed, and a hidden tool is one `set_phase` away. `list_tool_groups`
  shows the groups, and you can also start pre-gated with `--phase p3` or
  `AUDIT_CORE_MCP_PHASES=p3`. **p3 is the one fat phase.** Its 74 `*_scan` producers
  split into `p3-scan:{core,erc,aa,crypto}` sub-groups that you opt into only for a
  targeted single-scanner re-run, and `scan_all` stays visible in plain `p3`. The gating flags, the
terse-return env vars, and the `.mcp.json` knobs are catalogued in
[configuration](configuration.md).
- **Terse returns (ON by default here).** `.mcp.json` sets `AUDIT_CORE_MCP_TERSE=1`, so
  every tool writes its artifact to disk and returns a compact digest (counts plus an
  `audit://<name>` resource URI) instead of echoing the full JSON. Read the full artifact
  through that resource only when you need finding-level detail. `set_verbosity("full")`
  switches to inline JSON for the session, and `list_artifacts` enumerates what is on disk.
- **Graceful degradation is the contract.** Every tool no-ops with a `skippedReason` when
  its external binary is absent. A skipped tool is normal, so surface it and keep going.
  Run `/doctor` (`tools_report`) first to set expectations.
- **Run the full applicable surface each phase (completeness).** Within a phase, do not
  cherry-pick the load-bearing tools named by the slash command. Run *every* tool the phase
  exposes that applies to this target, then account for the rest. The command names only
  the load-bearing few. The full set is the phase's tool table below, and `set_phase("pN")`
  plus `list_tool_groups` enumerate it live. "Applies" means the tool's precondition holds
  for the target, so route by what p1 fingerprinting and the p2 threat model found:
  protocol category, ERCs and token standards, upgrade model, cross-chain and bridge
  surface, oracle and AMM usage. For p3, `scan_all` runs every source-level scanner at
  once, so prefer it over hand-picking a handful. A tool is legitimately *not* run in only
  two cases: it is genuinely N/A for the target, in which case record why, or its external
  binary is absent, in which case it no-ops with a `skippedReason` under the degradation
  contract rather than by choice. **Close each phase by reconciling its surface** (tools
  run, tools N/A with a reason, and tools skipped for a missing binary), so that "did not
  run" is always a recorded decision rather than an oversight.
- **Every reported finding ships with a PoC.** A bug is not reported until it is
  *demonstrated*. An exploitable finding carries a **runnable PoC**: a Foundry test that
  compiles and whose assertion holds *for the right reason*, built in Phase 6. A finding is
  not "validated" until its PoC reproduces. The only findings that may ship without a
  runnable exploit are those where one is genuinely N/A (informational, gas or QA, or a
  pure trusted-admin, centralization or design risk), and each of those still carries a
  concrete demonstration, either a minimal reproducing test or a precise step-by-step
  scenario, plus a one-line reason a runnable exploit does not apply. **"I could not build
  the PoC" is *unproven*, not a carve-out.** Such a finding stays a candidate rather than a
  reported bug.
- **Subagents keep the main thread lean.** Each phase has a lead that fans out to
  domain specialists, in parallel where they are independent, and synthesizes their
  output in its own isolated context before returning a concise result. The slash commands
  delegate to the leads, and you can also invoke any specialist directly.
- **Read the skeleton before the source.** p1's `skeleton` emits `skeleton.md`: every
  contract and module, and every function and modifier signature with the body elided
  to `{ /* N lines */ }`. That is the whole control surface at about 10-20% of the
  raw-source tokens. Orient there, and open a full body only where it points you.

---

## p0: Scoping (`p0_scoping/`)

**Purpose.** Establish the engagement's ground truth before any analysis: the effective
in-scope and out-of-scope surface, the upgrade and trust model, provenance integrity, and
where effort should concentrate. A provenance red flag caps how far the rest of the audit
can trust the source. This phase also runs a **tool-environment pre-flight**, a
*report, install, re-verify* loop: `tools_report` and `check_external_server_env`, then
`scripts/install-audit-toolchains.sh`, then `tools_report` again, plus the pack's
`<pack>-doctor` for a non-EVM target. The tools every *later* phase needs (static
analysis, fuzzing, formal and symbolic) are therefore installed *before* the audit runs,
rather than discovered as a silently degraded phase later.

**Command:** `/scope` (starts `set_phase("p0")`). **Lead:** `scope-analyst`

| Tool | What it does |
|---|---|
| `tools_report` | **Pre-flight**: ✓/✗ table of the ~60 optional external binaries (Slither, Aderyn, Mythril, Semgrep, Foundry, Echidna, Medusa, Halmos, …) grouped by the phase that invokes each, with a per-tool install hint for what is missing, so load-bearing gaps are surfaced (and fixable) before analysis begins |
| `check_external_server_env` | **Pre-flight**: confirms the external data-source MCP servers (Etherscan, GitHub, …) have their required env vars set (missing-key servers simply will not connect) |
| `scripts/install-audit-toolchains.sh` | **Pre-flight**: bundled installer that un-degrades the load-bearing static-analysis / fuzzing / formal toolchains (idempotent + best-effort), `--analysis` for just those, `--pip-only` for the Python tools |
| `engagement_source` | Bounty competition link + resolved GitHub repo, writes `scope.json` (`source` block) and auto-detects the platform |
| `scope_recon` | Framework, contracts, dependencies, upgrade model, writes `scope.json` |
| `provenance_check` | Commit integrity, submodule pinning, build reproducibility, deployed-bytecode match, writes `provenance.json` |
| `target_profile` | Protocol type, attacker objectives, in/out-of-scope selection, writes `target-profile.json` |
| `effort_estimate`, `sbom`, `deployment_set` | (formal engagement) hour budget, SBOM, deployed address set |
| `engagement_terms`, `intake`, `scope_conflicts`, `scope_signoff` | Rules of engagement, intake readiness, conflict/sign-off gate |
| `rule_equivalence` | **Pre-flight**: checks the packaged Datalog rule packs against their golden models, and against Soufflé when `logos` has it, writes `rule-equivalence.json`. Every declarative producer downstream degrades to "derived nothing" if a ruleset regressed, which reads exactly like a clean target |

**Consumes:** the repo itself (build files, deploy scripts, submodules, vendored `lib/`).
**Produces:** `scope.json`, `provenance.json`, `target-profile.json`, and (optional)
`effort-estimate.json`, `sbom.json`, `deployment-set.json`, `engagement-terms.json`,
`intake.json`, `scope-conflicts.json`, `scope-signoff.json`, `rule-equivalence.json`. See [artifacts](artifacts.md)
for the schema of every file this phase reads and writes.

**Subagents.** `scope-analyst` fans out to `provenance-analyst` (commit integrity, dependency
pinning, build reproducibility, supply-chain). See [subagents](subagents.md) for each
agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A crisp in/out-of-scope boundary, a named upgrade/trust model, and
a provenance verdict that is either clean or loudly flagged: the typical surfacing here is
an unpinned dependency, an unreproducible build, a deployed-bytecode mismatch, or an in-scope
file that is really a modified fork.

**Gotchas.** Provenance issues (unpinned deps, unreproducible build, bytecode mismatch)
are findings in their own right. Surface them loudly and, in `/audit`, **stop and alert
the user**. Out-of-scope ≠ irrelevant: note where in-scope code *trusts* an out-of-scope
component. Flag any in-scope file that is really a modified fork, and route it to
`/fork-delta`.

---

## p1: Fingerprinting (`p1_fingerprinting/`)

**Purpose.** Build a risk-oriented map of the system (framework, ERCs, actors, value
flow, dependencies, architecture, lineage) plus the signature-level source `skeleton`.
Orient the audit here before anyone reads a contract top-to-bottom.

**Command:** `/fingerprint` (starts `set_phase("p1")`). **Lead:** `fingerprint-analyst`

| Group | Tools |
|---|---|
| Environment / skeleton | `environment_setup`, `skeleton` |
| Surface & routing | `surface_scan`, `control_plane_scan`, `value_flow_scan`, `dependency_scan`, `test_scan`, `doc_recon` |
| Fingerprints | `metadata_fingerprint`, `selector_fingerprint`, `abi_fingerprint`, `structural_fingerprint`, `similarity_fingerprint`, `fingerprinting_questions` |
| Coverage / viz | `forge_coverage`, `hardhat_coverage`, `source_level_arch_viz`, `storage_layout_viz`, `storage_layout_diff`, `bytecode_arch_viz`, `graph_analysis` |
| Compliance / composability | `erc_compliance`, and the composability suite: `return_value_assumptions`, `token_compatibility_matrix`, `read_only_reentrancy`, `permit2_scan`, `integration_packs_scan`, `composability_scan` |
| Lineage | `fork_delta`, `zk_provenance` |
| Negative space | `value_flow_completeness`: sinks with no drain, locks never cleared, the missing-mechanism class |

**Route detectors by what `surface_scan` finds:**

- access/privilege maps to `control_plane_scan`
- value-moving maps to `value_flow_scan` / `token_compatibility_matrix` /
  `read_only_reentrancy` / `composability_scan`
- upgradeable maps to `storage_layout_viz` (+ `storage_layout_diff`) / `erc_compliance`
- structure/lineage maps to `graph_analysis` / `similarity_fingerprint` / `fork_delta`

**Consumes:** `p0_scoping/*.json`.
**Produces:** `fingerprint.json`, `actors.json`, `value-flow.json`, `attack-surface.json`,
`graph-analysis.json`, `visualizations.json`, `erc-compliance.json`, `fork-delta.json`,
`recon.json`, `value-flow-completeness.json`, `skeleton.json` (+ `skeleton.md`), and the
composability outputs. See [artifacts](artifacts.md)
for the schema of every file this phase reads and writes.

**Subagents.** `fingerprint-analyst` fans out (parallel) to `value-flow-analyst`
(custody, tokens, fees, MEV), `access-model-analyst` (roles, privileges, trusted
computing base), `dependency-analyst` (external deps + integration hazards),
`fork-lineage-analyst` (fork base + diff review queue). See [subagents](subagents.md) for
each agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A risk-oriented map where every value-moving path, privileged actor,
and external dependency is named and the review-worthy contracts are ranked: surfacing token
weirdness the system must tolerate, read-only-reentrancy exposure, and any fork lineage worth
diffing before a line of source is read top-to-bottom.

**Gotchas.** **Read `skeleton.md` first.** It lists every function/modifier signature
with bodies elided. Open full source only where it points you. Route detectors by
protocol category, do not run everything blindly. Covers Solidity plus the brace-based
packs (Rust, Cairo, Move, Sway, Aiken, TON FunC + Tact) and Circom circuits.

---

## p2: Threat modeling (`p2_threat_modeling/`)

**Purpose.** Reason from the fingerprint to *how the system breaks*: trust boundaries,
protocol invariants, attack trees, and the risk-prioritised review lanes that drive p4.

**Command:** `/threat-model` (starts `set_phase("p2")`). **Lead:** `threat-modeler`

| Tool | What it does |
|---|---|
| `trust_boundaries` | External call sites, privilege-escalation paths, oracle deps, inline assembly |
| `boundary_analysis` | Cross-boundary trust paths and where validation is missing |
| `environment_audit` | Deployment config, compiler/optimizer settings, infra assumptions |
| `threat_tooling` | Risk clusters, attack hypotheses, attack trees, folds into `threat-model.json` |
| `spec_reconstruction` | Invariants (stated / inferred / broken / untested), writes `invariants.json` |
| `invariant_expressions_prepare` / `_apply` | Give each prose invariant a machine-checkable Solidity `expression`. **Without this Phase 5 has nothing to compile** |
| `review_planning` | Review lanes + risk-ordered sequencing (**the plan `/review` executes**) |
| `checklist` | Protocol-specific historical-findings checklist, writes `checklist.json` |
| `adversary_hypotheses` | Ranked adversary hypotheses, writes `adversary-hypotheses.json` |
| `economic_attack_paths` | 2.15: which economic attack SHAPES apply here (flash-loan → move a price → extract, and the rest), sized for net profit. Hypothesis generation beside `adversary_hypotheses` and `attack_scenarios`, so it lands before the PoC set is chosen rather than after (#3545). Writes `economic-attack-paths.json` |
| `mitigation_cutset` | After `attack_scenarios`: the smallest guard set that breaks every enumerated attack path, ranked by paths severed. Feeds the p9 fix order and the p8 report |
| `privilege_minimization` | Capabilities a role holds that no code-enforced path requires, ranked by blast radius. Feeds the p4 access-control lane |
| `review_allocation` | After `review_planning`: spend `budget_hours` on the highest risk-weighted loci. Feeds the p4 lane briefing |
| `threat_outputs` | Consolidate everything into the final `threat-model.json` |
| **Conditional lanes** | Cross-chain/bridge maps to `cross_chain_code_scan`, `message_lifecycle_analysis`, `vm_semantic_diff`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `assumption_liveness_analysis`. State machines map to `state_machine_analysis`. Then `scenario_harness_generator` for test scenarios, and `design_model_check` for the design-level temporal/reachability pass. |

> **An invariant without an `expression` is never checked.** `spec_reconstruction`
> writes prose; `invariant_suite` (p5) can only compile an invariant that also carries
> a Solidity `expression`. Nothing used to ask for one, and across ten engagements 983
> invariants carried 2 expressions — so p5 encoded 0 of 2705 properties and every fuzz
> campaign decided nothing. Run `invariant_expressions_prepare`, author the Solidity,
> and apply it. Two shapes work: a **predicate** the fuzzer asserts
> (`target.totalSupply() >= target.balanceOf(address(0))`), or a **scenario** that
> drives its own calls and ends in an assert
> (`vm.prank(notOwner); vm.expectRevert(); target.setFee(1);`) — the latter is how
> "only R may call F" becomes checkable. p5 compiles each and drops what does not
> build, so a wrong guess costs one property, not the suite.

**Consumes:** `p1_fingerprinting/*.json`.
**Produces:** `threat-model.json` (the consolidation target for trust boundaries,
boundary analysis, environment audit, threat tooling, review planning, threat outputs),
`invariants.json`, `checklist.json`, `adversary-hypotheses.json`, plus the conditional
cross-chain / state-machine outputs (`config-interactions.json`,
`oapp-integration-misuse.json`, `assumption-liveness.json`, `scenario-harnesses.json`). See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.

**Subagents.** `threat-modeler` fans out (parallel) to `trust-boundary-mapper` (seams +
assumptions), `invariant-deriver` (concrete, checkable properties), `attack-tree-builder`
(objectives, then paths, then leaf preconditions). See [subagents](subagents.md) for each agent's
brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A set of concrete, checkable invariants and risk-ordered review
lanes: the attack-tree leaves become p4's review targets and the untested-invariant list
becomes what p5 makes executable. Aspirational prose is not an invariant.

**Gotchas.** Invariants must be concrete and checkable (something a fuzzer or human can
test), not aspirational prose. Flag which are **untested**. Distinguish "trusted by
design" (admin) from "trust bug" (unintended), and record trusted-admin assumptions so
p7 can dispute bounty claims later.

---

## p3: Automated triage (`p3_automated_triage/`)

**Purpose.** Run the wrapped static analyzers + the 74 source-level `*_scan`
detectors, fold everything into `static-analysis.json`, then dedup / cross-reference /
FP-classify into a risk-ordered manual-review queue.

**Command:** `/triage` (starts `set_phase("p3")`). **Lead:** `triage-analyst`

| Tool | What it does |
|---|---|
| `standard_static_analyzers` | Wrapped Slither / Aderyn / Mythril / semgrep / …, folds into `static-analysis.json` |
| `smtcheck` | solc's built-in SMTChecker (CHC/BMC): per-line overflow / underflow / divByZero / out-of-bounds / reachable-assert, folds into `static-analysis.json`. Needs no external binary beyond a solc the target pragma admits |
| `scan_all` | Runs every curated zero-false-positive `*_scan` producer in one shot |
| `reentrancy` | Dedicated reentrancy pass (classic / read-only / cross-function) |
| `known_exploit_matching` | Match loci against a known-exploit corpus, writes `known-exploit-matches.json` |
| `coverage_analysis` | Test-coverage gaps over the in-scope surface, writes `coverage-analysis.json` |
| `triage_workflow` | Dedup, cluster, FP-classify, writes `triage.json` (+ `triage-summary.md`) |
| Individual scanners | `oracle_scan`, `access_scan`, `arithmetic_scan`, `proxy_scan`, `mev_scan`, `bridge_scan`, `governance_scan`, …: opt in via `set_phase("p3-scan:<domain>")` for a targeted re-run |
| Standalone (not in `scan_all`) | `code_hygiene_scan`, `conservation_scan`, `effect_scan`, `interval_scan`, `pause_coverage_scan`, `pragma_scan`, `process_defect_scan`, `spec_conformance_scan`, `taint_scan`, `vyper_scan`: opt-in passes kept out of the curated aggregate so it stays zero-FP. A `scan_all` run does **not** account for them — each stays open in `phase_status` until it is run or waived (`phase_surface.SCAN_ALL_STANDALONE` is the derived source of truth) |
| `solql_query` | SolQL-lite declarative detectors over the AST fact schema, each finding carrying the facts its rule fired on, writes `solql.json` and folds into `static-analysis.json` |
| `negative_space` | The missing-mechanism family by negation-as-failure, writes `negative-space.json` and folds into `static-analysis.json`. Advisory, so it is a standalone pass rather than part of the curated `scan_all` sweep |

**Consumes:** `p1_fingerprinting/*.json`, `p2_threat_modeling/*.json`.
**Produces:** `static-analysis.json`, `triage.json` (+ `triage-summary.md`),
`coverage-analysis.json`, `known-exploit-matches.json`, `solql.json`,
`negative-space.json`. See [artifacts](artifacts.md) for the
schema of every file this phase reads and writes.

**Subagents.** `triage-analyst` (dedup, TP/FP split, read the cited `file:line`), then hands off to
`threat-xref-prioritizer` (cross-reference survivors against the threat model, producing the
risk-ordered review queue). See [subagents](subagents.md) for each agent's brief and
least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A deduped, FP-classified, risk-ordered manual-review queue where
every survivor cites a real `file:line` and category-benign noise (e.g. a reentrancy flag on
a function already under a lock) has been filtered out.

**Gotchas.** Under gating, `set_phase("p3")` keeps the orchestration tools + `scan_all`.
The individual scanners live in `p3-scan:{core,erc,aa,crypto}` sub-groups. Opt into one
only for a targeted single-scanner re-run. Justify each classification against the actual
code. Do not trust the detector label alone. Filter category-benign noise (e.g. a
"reentrancy" flag on a function already under a lock).

---

## p4: Manual review (`p4_manual_review/`)

**Purpose.** The core auditing work: read the prioritised loci, verify each invariant by
hand, hunt business-logic and composition bugs, and record findings with evidence.

**Command:** `/review` (starts `set_phase("p4")`). **Lead:** `manual-reviewer`

| Tool | What it does |
|---|---|
| `review_prep` | Transfer sites, auth surface, dependency CVEs, upgrade-safety & gas checks, writes `review-prep.json` |
| `review_workspace` | Accounting equations, cross-contract accounting, MEV surface, fuzz scaffolds, writes `review-workspace.json` |
| `surface_sweep` | Every downstream consequence per attacker-controlled/privileged entrypoint: the enumerate-them-all completeness map, writes `surface-sweep.json` |
| `business_logic_review`, `lifecycle_review`, `async_composition` | Per-lane checklists, invariants to verify, and the specific loci to inspect |
| `add_finding`, `add_suspicious_site`, `promote_to_exploit_candidate`, `add_untested_invariant` | The finding recorders: nothing lives only in your head |
| `prepare_untested_invariant_expressions`, `apply_untested_invariant_expressions` | 4C: give every recorded invariant a machine-checkable Solidity form, so Phase 5 fuzzes it instead of listing it. Phase 2 has this cycle and reached 70 of 72; without it Phase 4 reached 0 of 20 |
| `prepare_finding_proposals` / `apply_finding_proposals` | The propose-then-apply bridge for finding write-ups |
| `lane_briefing` | Each lane's slice of the target, derived from its own source with the `file:line` that produced every lead, so a lane starts from evidence rather than a generic lens |
| `lane_convergence` | Clusters findings that several lanes reached independently, so agreement between lanes is visible instead of arriving as duplicates |
| `merge_lane_shards` | Folds every per-lane shard into the shared p4 artefacts as the **single writer**, allocating every id once. Needed only when the lanes run in separate containers: the recorders' `artifact_lock` is a per-host primitive, so it does not serialise them (#3330) |

**Consumes:** the review lanes from `p2_threat_modeling/threat-model.json` (built by
`review_planning`), the triaged queue from `p3_automated_triage/triage.json`,
`p1_fingerprinting/skeleton.md`, and the actual source at the cited loci.
**Produces:** `review-prep.json`, `review-workspace.json`, `surface-sweep.json`,
`business-logic-review.json`, `lifecycle-review.json`, `async-composition.json`,
`findings.json`, `suspicious-sites.json`, `exploit-candidates.json`,
`untested-invariants.json`, `lane-shard-merge.json` (only after a distributed
fan-out). See [artifacts](artifacts.md) for the schema of every file this phase
reads and writes.

**Subagents (review lanes).** `manual-reviewer` fans out in parallel to ten lane
specialists, then dedups and consolidates: `access-control-reviewer`,
`accounting-reviewer`, `oracle-pricing-reviewer`, `reentrancy-composition-reviewer`,
`upgradeability-reviewer`, `cross-chain-reviewer`, `mev-ordering-reviewer`,
`business-logic-reviewer`, `spec-conformance-reviewer`,
`account-abstraction-reviewer`. The last two of those are conditional:
`cross-chain-reviewer` on a bridge/messaging surface, `account-abstraction-reviewer`
on an ERC-4337 / ERC-6900 / ERC-7579 / EIP-7702 / Safe-module surface. See
[subagents](subagents.md) for each lane's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** Confirmed findings that each carry a concrete failure story and
`file:line` evidence (the business-logic, accounting, access-control and composition bugs no
generic detector catches), with depth on the high-value lanes and an explicit note of what
was not reached.

**Gotchas.** A finding needs a **concrete failure story** (inputs/state leading to a wrong outcome),
not a vibe. If you cannot construct one, record a *suspicious-site* to revisit, not a
confirmed finding. Orient on the skeleton, open full bodies only where a lane sends you,
and always cite `file:line`. Prefer depth on high-value lanes over shallow coverage of
everything, and say what you did not get to.

---

## p5: Dynamic analysis (`p5_dynamic_analysis/`)

**Purpose.** Make the invariants *executable*: author harnesses that compile and run,
drive the fuzzers/provers, and triage counterexamples into confirmed findings.

**Command:** `/dynamic` (starts `set_phase("p5")`). **Lead:** `dynamic-analyst`

| Group | Tools |
|---|---|
| Prep / workspace | `test_prep`, `test_workspace`, `test_results` |
| Invariant suite | `gen_invariants` (emits a runnable Foundry invariant suite under `<repo>/test/audit-core/`, seeded from the protocol's real actors/functions/invariants) |
| Symbolic / formal | `halmos_check`, `certora_prep`, `scribble_arm`, `formal_verify` (`smtcheck` moved to p3: what it emits is per-line triage, not a property discharge) |
| Robustness | `mutation_test`, `invariant_kill_rate`, `gas_dos_test`, `fork_test`, `incentive_sim` |
| Fuzzing | **baseline: Foundry's built-in invariant fuzzer** (`test_results` runs `forge test` over the generated suite, needs only `forge`, no echidna/medusa/halmos). Echidna / medusa layer on deeper campaigns via `test_workspace` when present |

**Consumes:** invariants/untested properties from `p2_threat_modeling/invariants.json` and
`p4_manual_review/`, actors/value-flow from `p1_fingerprinting/`.
**Produces:** `test-prep.json`, `test-workspace.json`, `test-results.json`, plus
formal/mutation/gas/fork/incentive outputs (`formal-verification.json`,
`mutation-results.json`, `gas-dos.json`, `fork-testing.json`, `incentive-simulation.json`). See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.

**Subagents.** `dynamic-analyst` runs the harness engineer first, then fans out the
drivers in parallel: `invariant-harness-engineer` (the compiling suite), `fuzzing-engineer`
(Echidna/Medusa/Foundry campaigns), `formal-verifier` (Halmos/SMTChecker/Certora/Scribble),
`mutation-coverage-analyst` (surviving mutants, coverage gaps, gas-DoS, fork tests). See
[subagents](subagents.md) for each agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** Invariants made executable: a harness that compiles, catches a
deliberately-seeded violation, and turns counterexamples into confirmed findings, plus an
honest account of which invariants were exercised and which tools were absent.

**Gotchas.** A harness that does not compile or trivially passes is **worthless**. Verify
`forge build` succeeds and that a deliberately-seeded violation IS caught before trusting
a green run. Distinguish a real invariant break from a bad assertion or unrealistic setup.
Report coverage honestly: which invariants got exercised, which tools were absent.
**Echidna/Medusa/Halmos absence is not "no property-fuzzing campaign":** Foundry's own
invariant fuzzer (`forge test` over the generated suite) is the baseline campaign and runs
on `forge` alone. `test_results` executes it automatically for a Foundry-project target.
The missing tools degrade only the *enhancement* campaigns.

---

## p6: Exploit development (`p6_exploit_development/`)

**Purpose.** Turn confirmed/dynamically-confirmed findings into compiling, running PoCs
and judge economic viability: separate "theoretically possible" from "actually worth
doing."

**Command:** `/exploit` (starts `set_phase("p6")`). **Lead:** `exploit-dev`

| Tool | What it does |
|---|---|
| `exploit_prep` | Foundry-style PoC scaffolds with `// TODO` fill-ins (setup, attack call, assertion) + economics templates, writes `exploit-prep.json` |
| `exploit_chains` | Compose multi-step chains where findings combine into a larger impact, writes `exploit-chains.json` |
| `exploit_validation` | Red-team checklists, compilation, incentive screens against each PoC, writes `exploit-validation.json` |
| `economic_modeling`, `profitability_ledger` | Attacker capital, flash-loan availability, gas/MEV cost, net profit, plus liquidation cascades, plus governance-attack cost. Both have CLI twins (`economic-modeling` gained one in #2208, closing the last p6 dual-surface gap). **Model the economics where the PoC is**: net profitability needs attacker capital and gas profile, neither concrete until the PoC exists. The enumeration moved to p2 and the ranking to p7 (#3545, #3546) |
| `chora_sweep` | Bad debt that builds up over many blocks through oracle lag, auctions and waiting liquidators. Simulated by Chora from `chora-market.json`; only `reproduced`, shown by a Foundry test on the target, is a candidate. Writes `chora-sweep.json` |
| `validated_findings` | Promote the candidates that survive validation into `validated-findings.json` |
| `prepare_author_fields` / `apply_author_fields` | The propose-then-apply bridge for author-supplied fields |

**Consumes:** candidate findings from `p4_manual_review/` and the dynamically-confirmed
ones from `p5_dynamic_analysis/test-results.json`, and the value-flow/custody map from p1.
**Produces:** `exploit-prep.json`, `exploit-validation.json`, `exploit-chains.json`,
`validated-findings.json`, `economic-modeling.json`, `profitability-ledger.json`. See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.
(`economic-attack-paths.json` moved to `p2_threat_modeling/` and
`economic-optimum.json` / `exploit-frontier.json` to `p7_severity_triage/` with the
tools that write them, #3548.)

**Subagents.** `exploit-dev` fans out to `poc-author` (complete the scaffolds into running PoCs),
`exploit-chain-composer` (combine findings into chains), `economic-viability-modeler`
(is each attack net-profitable?). See [subagents](subagents.md) for each agent's brief and
least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** PoCs that compile and whose exploit assertion actually holds, each
with an explicit net-profitability verdict: the value here is separating *possible* from
*profitable* and composing findings into chains that reach a larger impact than any one alone.

**Gotchas.** A finding is **not validated** until its PoC compiles and the exploit
assertion actually holds. A scaffold you couldn't complete is "unproven," not
"confirmed." Be adversarial toward your own PoC (does an overlooked guard block it?
does the assertion pass for the wrong reason?). Distinguish **possible** from
**profitable**. An explicit "not net-profitable" verdict is a real result. An *absent*
economics block is not evidence either way. Never claim on-chain execution.

---

## p7: Severity triage (`p7_severity_triage/`)

**Purpose.** Calibrate each confirmed finding to a defensible, consistent severity:
impact × likelihood, using the earlier phases' economic/PoC evidence. See
[severity-model.md](severity-model.md).

**Command:** `/severity` (starts `set_phase("p7")`). **Lead:** `severity-analyst`

| Tool | What it does |
|---|---|
| `severity_prep` | Impact categorisation, confidence scoring, platform-rubric prefill, duplicate-likelihood, writes `severity-prep.json` |
| `severity_calibration` | Impact × likelihood, chain-severity, condition annotation, design-vs-implementation flag, payout bands, writes `severity-calibration.json` |
| `severity_triage` | Merge the calibrated severities into `triaged-findings.json` (seeds each finding's severity from the p4 `add_finding` prior. The 7A/7B heuristic is kept as `suggestedSeverity`) |
| `economic_optimum` | 7D: optimal attack portfolio under a capital budget (knapsack, via `logos`). **Profitability IS likelihood** for a rational attacker, so a profit ranking is one of the two axes p7 already scores on rather than a separate output (#3546) |
| `exploit_frontier` | 7E: the non-dominated exploit set over (profit, capital, detectability) — the trade-off surface rather than one arbitrary point on it. Ranks PoC-proven single-step findings beside the composed chains. Deciding that net profit is the wrong frame for a griefing finding, and scoring it on value DENIED instead, is a severity judgement, so it belongs here (#3546) |
| `prepare_severity_decisions` / `apply_severity_decisions` | The propose-then-apply bridge for severity decisions. **Run `severity_triage` first.** `apply` writes `finalSeverity` onto the records `severity_triage` created in `triaged-findings.json`. If `apply` runs before `severity_triage`, every proposal is skipped |

**Consumes:** validated findings + economics from `p4_manual_review/` and
`p6_exploit_development/`, plus the pipeline's calibrated-confidence model
(`audit_core.confidence`).
**Produces:** `severity-prep.json`, `severity-calibration.json`, `triaged-findings.json`. See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.

**Subagents.** `severity-analyst` fans out to `dedup-dispute-analyst` (deduplicate, score
duplicate-likelihood, prepare dispute material for trusted-admin / out-of-scope claims). See
[subagents](subagents.md) for each agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A defensible, consistent severity per finding with the rubric
stated: same impact × likelihood implies the same severity, PoC-backed Highs, an explicit lowering
only on a proven "not profitable," and disputed trusted-admin / out-of-scope claims documented.

**Gotchas.** Be consistent: same impact + likelihood implies the same severity. State the rubric.
A finding with **no reproducing PoC** and only a lone detector hit is not High. An
explicit "not profitable" verdict genuinely lowers severity. An *absent* economics block
does not. Prefer the pipeline's confidence score as a prior. Override only with a written
reason.

---

## p8: Reporting (`p8_reporting/`)

**Purpose.** Assemble the client-ready report from confirmed, severity-calibrated
findings: present, do not invent. See [reporting.md](reporting.md).

**Command:** `/report` (starts `set_phase("p8")`). **Lead:** `report-writer`

| Tool | What it does |
|---|---|
| `report_prep` | Marshal findings + scope into the report skeleton, writes `report-prep.json` |
| `report_validation` | Check every finding has the required fields/evidence, writes `report-validation.json` |
| `report_write` | Render `report.json` + Markdown. `--html`/`--view`/`--theme` render themed `report.html` / `report.exec.html` / `report.submission.html` |
| `coverage_dashboard` | Coverage summary (tools run, phases skipped), writes `coverage.json` |
| `disclosure` | Responsible-disclosure / embargo plan, writes `disclosure.json` |
| `prepare_report_writeups` / `apply_report_writeups` | The propose-then-apply bridge for per-finding write-ups |

**Consumes:** confirmed + severity-calibrated findings from `p4_manual_review/`,
`p6_exploit_development/`, `p7_severity_triage/`, plus scope/target profile from `p0_scoping/`.
**Produces:** `report-prep.json`, `report-validation.json`, `report.json` (+ rendered
`report.md` / `report.html`), `coverage.json`, `disclosure.json`. See [artifacts](artifacts.md)
for the schema of every file this phase reads and writes.

**Subagents.** `report-writer` fans out to `disclosure-redaction-reviewer` (scrub secrets, plan
disclosure/embargo before anything leaves the machine). See [subagents](subagents.md) for each
agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A client-ready report where every claim traces to an artifact or
cited code, remediations are specific and actionable (not "consider reviewing"), nothing is
invented, and the output is secrets-clean after the redaction guard.

**Gotchas.** Every claim traces to an artifact or cited code. If a finding lacks a PoC,
say so plainly. Write remediations as specific, actionable changes, not "consider
reviewing." **Redaction:** reports can carry private RPC URLs, API keys, or seed
mnemonics pulled from artifacts. The renderer applies the redaction guard
(`audit_core.redact`) on both the Markdown and HTML paths, but never paste secrets into
chat.

---

## p9: Remediation (`p9_remediation/`)

**Purpose.** Verify that fixes on a fix-branch resolve each finding's **root cause** (not
just the symptom), introduce no regressions, and are upgrade-safe: treat the fix diff as
fresh, unaudited code.

**Command:** `/remediate` (starts `set_phase("p9")`). **Lead:** `remediation-verifier`

| Tool | What it does |
|---|---|
| `remediation_check` | Diff the fix-branch vs the audited baseline (pass `fix_branch` / `base_branch`), verify each root cause is fixed, check upgrade safety, detect regressions |
| `remediation_review` | Per-finding review of whether the fix is adequate and complete, writes `remediation-review.json` |
| `remediation_finalize` | Per-finding sign-off, writes terminal `remediation.json` |
| `prepare_rootcause_verdicts` / `apply_rootcause_verdicts` | The propose-then-apply bridge for root-cause verdicts |

**Consumes:** the audited findings from `p7_severity_triage/triaged-findings.json` and
`p8_reporting/report.json`, plus the fix-branch vs the audited baseline.
**Produces:** `remediation.json`, `remediation-review.json` (+ `rootcause-verdicts.json`). See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.

**Subagents.** `remediation-verifier` fans out to `regression-upgrade-safety-reviewer` (read the fix
diff adversarially for new bugs and storage-layout / upgrade-safety breaks). See
[subagents](subagents.md) for each agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A per-finding verdict (**fixed / partial / mitigated /
acknowledged / disputed**) grounded in the fix diff, with each root cause verified and upgrade-safety
confirmed. Catching a fix that introduces a worse bug than it closed is the highest-value result.

**Gotchas.** "The PoC no longer works" is **necessary, not sufficient**. Verify the root
cause or mark the fix `partial`. A fix can introduce a worse bug than it closed (new
external call, altered access, storage-layout shift on an upgradeable contract). Be
explicit per finding: **fixed / partial / mitigated / acknowledged / disputed**, with the
diff evidence.

---

## p10: Monitoring (`p10_monitoring/`)

**Purpose.** Turn the audit's knowledge into live defenses for a **deployed** target:
post-deployment monitors, the incident-response runbook, and continuous re-audit triggers.

**Command:** `/monitor` (starts `set_phase("p10")`). **Lead:** `monitoring-engineer`

| Tool | What it does |
|---|---|
| `monitoring_setup` | Derive the operated monitor set (coverage, named owners, on-call, thresholds) from `remediation.json` into `monitoring.json` |
| `invariant_monitor` | Lower each p2 invariant to a per-block runtime monitor that fires when the audited property breaks, into `monitor-patterns.json` |
| `exploit_monitor` | Lower each demonstrated p6 exploit to the correlated event sequence that is its on-chain signature, into `monitor-patterns.json` |
| `monitor_compile` | Compile those patterns to Forta / OZ Defender / Tenderly configurations, into `compiled-monitors.json` |
| `monitor_scaffold` | Emit runnable Forta / OZ Defender / Tenderly / CI scaffolds + the IR runbook under `scaffolds/`, including a file per compiled config |
| `reaudit_delta` | Wire diff-detection against the audited baseline. Classify each change as no-op, targeted diff-audit, or full re-scope, and write `reaudit-delta.json` |
| `monitor_finalize` | IR-readiness sign-off + bug-bounty triage/SLA, finalizes `monitoring.json` |

**Consumes:** `p9_remediation/remediation.json` (deployed baseline + coverage source),
`p2_threat_modeling/` (boundaries, invariants), `p6_exploit_development/` (the proven
exploits the detection patterns watch for), `p1_fingerprinting/` (value-flow), and the
deployed addresses/chains (ask the user for these).
**Produces:** `monitoring.json`, `monitor-patterns.json`, `compiled-monitors.json`,
`reaudit-delta.json`, plus a `scaffolds/` directory. See
[artifacts](artifacts.md) for the schema of every file this phase reads and writes.

**Subagents.** `monitoring-engineer` fans out to `ir-runbook-engineer` (pause drill,
escalation tree, war-room, on-chain response playbook) and `reaudit-trigger-analyst`
(diff-detection + change-to-re-scope classification). See [subagents](subagents.md) for each
agent's brief and least-privilege tool scope.

**Tools.** The table above names the load-bearing tools. The phase's full MCP/CLI surface
is catalogued in the [MCP reference](mcp-reference.md) and [CLI reference](cli-reference.md).

**What good looks like.** A live monitor set with named owners, an exercised IR runbook, and
wired re-audit triggers: the p2 invariants turned into on-chain assertions and the
governance/timelock queue watched, not just executed upgrades.

**Gotchas.** A monitor with **no owner is not a monitor**. Assign one before calling it
active. Turn the p2 invariants into live on-chain assertions. Do not invent generic alerts.
Watch the governance/timelock queue, not just executed upgrades. **Phase 10 is a loop,
not a terminus**. Every upgrade and incident re-enters it, and a value-flow or upgrade-model
change re-enters Phase 0.

---

## Cross-cutting commands

These are not tied to a single phase.

| Command | Tool | What it does |
|---|---|---|
| `/doctor` | `tools_report` | ✓/✗ table of the ~60 optional external tools (Slither, Aderyn, Mythril, Foundry, Echidna, Medusa, Halmos, Heimdall, sol2uml, semgrep, …), grouped by the phase that invokes each, **with a per-tool `→ install:` hint for what is missing**. **Run first.** It tells you how much of each phase will execute vs. degrade, and how to un-degrade it (`bash scripts/install-audit-toolchains.sh`). Phase 0's pre-flight runs this as a report, install, re-verify loop. |
| `/fork-delta` | `fork_delta` | "The bug lives in the diff." Detect the canonical upstream (Uniswap/Compound/Aave/Solmate/OZ/…), diff comment/whitespace-insensitively, classify each changed hunk, rank by risk, writes `p1_fingerprinting/fork-delta.json` with a `reviewOrder` queue (`file:startLine-endLine`, highest-risk first). |
| `/review-diff <repo> <base> [head]` | `review_diff` | PR-native diff review: scan only the `.sol` files the diff touched, widened to their **reverse-import closure**, with the curated `scan_all` set. Tags each finding `onChangedLine` (a CI bot can post it inline) or `dependent` (in a caller pulled in by the closure). Filtered to `severity_min`, redacted, writes `audit-output/review-diff.json`. Ships as a GitHub Action (`.github/workflows/pr-review.yml` + `scripts/pr_review_comment.py`). |
| `/sarif` | `export_sarif` | Map `triaged-findings.json` / `static-analysis.json` to SARIF 2.1.0 (`ruleId` = detector/DASP category, `level` = severity, `locations` = file+region), writes `audit-output/findings.sarif`. Run **after** `/triage` or `/severity`. |
| `/validate` | `validate` | Check every phase artifact against its schema + verify cross-phase integrity (later phases reference earlier IDs consistently). Run **between phase groups** so a malformed artifact cannot poison downstream phases. |
| `/pack-audit <ecosystem> <repo>` | pack CLI + `pack_bridge` | Full audit for a **non-EVM** target. |

### `/pack-audit`: non-EVM ecosystems

There are 12 non-EVM packs: `circom`, `solana`, `cairo`, `move`, `cosmwasm`, `ink`, `soroban`,
`stylus`, `sway`, `ton`, `cardano`, plus `rust_wasm`. The pack steps are CLI
subcommands (`<pack>-<verb>`, run via Bash, for example `audit-core <pack>-<verb> <repo>`, or
`PYTHONPATH=src python3 -m audit_core.cli <pack>-<verb> <repo>`), not MCP tools. The
bridge and everything downstream are MCP:

1. `<pack>-doctor`: which pack tools are installed.
2. `<pack>-fingerprint`: parse the pack's interface/IDL/modules, program identifiers, entry points.
3. `<pack>-threat-model`: the pack's vuln taxonomy + threat model.
4. `<pack>-detect`: run the pack's detectors, writes `audit-output/<pack>/findings.json`.
5. `<pack>-exploit-gen` (+ `<pack>-dynamic` / `<pack>-prove` / `<pack>-fuzz-gen` where supported): PoC scaffolds.
6. `pack_bridge(pack="<pack>", repo=…)` (MCP): normalise `<pack>/findings.json` into `p6_exploit_development/validated-findings.json`.
7. Continue on the shared pipeline: `/severity` (p7), then `/report` (p8). `/remediate` and `/monitor` also apply.

---

## Orchestration: `/audit`

`/audit <repo>` runs the whole adaptive pipeline (phases 0-9) end-to-end, delegating each
phase to its lead subagent and making adaptive decisions between phases based on what each
reveals. The loop is: **`set_phase("pN")`, then run the phase's tools, then read the resulting
`audit-output/p{N}_*/` artifact, then summarise, then route the next phase** by protocol category,
upgrade model, ERCs detected, and risk-cluster distribution.

- If **p0 provenance shows integrity issues, stop and alert the user** before continuing.
- Note every tool that degraded due to a missing binary. Never stop on a skip.
- The fully-automated phases (0-3) can also run unattended via the CLI `audit-core run`
  (`run_pipeline`).

**Final output** to the user: a one-paragraph executive summary, finding counts by
calibrated severity, the highest-severity confirmed findings with their PoC status, and
the paths to the generated artifacts under `audit-output/`, flagging any phase that
degraded due to a missing tool.
