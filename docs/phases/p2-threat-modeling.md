# Phase 2: Threat modeling

**Purpose.** Reason from the Phase 1 fingerprint to *how this system breaks*: enumerate
the trust boundaries an attacker crosses, derive the protocol invariants that must always
hold, decompose high-value objectives into attack trees, and emit the **risk-prioritised
review lanes** that drive Phase 4. This is the phase that turns "what the system is" into
"what to attack first."

**Position:** after [p1](p1-fingerprinting.md), before [p3](p3-automated-triage.md)

## What it does

Phase 2 is the audit's reasoning pivot. Phase 1 answered *what exists, who can act and where
value moves*. Phase 2 answers *where the assumptions are, which properties must hold, and
which scenarios most plausibly yield a critical*. It produces four durable outputs:

- **Trust boundaries.** Every seam where control or data crosses from less-trusted to
  more-trusted, each annotated with the assumption it rests on and what breaks if that
  assumption is false.
- **Invariants.** The concrete, checkable properties (supply conservation, solvency,
  share monotonicity, access constraints, lifecycle ordering), bucketed by domain and
  carrying a machine-checkable `expression` wherever one can be written.
- **Attack trees & adversary hypotheses.** Each high-value objective (drain, mint,
  seize, brick, freeze, censor) decomposed to leaf preconditions, ranked plausibility ×
  impact.
- **Review lanes.** The risk-ordered plan `/review` executes verbatim.

Nothing here is a finding yet. The output is a *map of where to look*: attack-tree leaves
become Phase 4's review targets, and the untested invariants Phase 4 records become what
Phase 5 makes executable.

## Inputs

Consumes `audit-output/p1_fingerprinting/*.json`, the risk-oriented system map:

| Artifact | What p2 reads it for |
|---|---|
| `fingerprint.json` | Framework, ERCs, protocol category: which lanes and checklist apply |
| `actors.json` | Roles/privileges: the privilege matrix and privilege-escalation boundaries |
| `value-flow.json` | Custody, fees, MEV surface: value-conservation & economic invariants |
| `attack-surface.json` | External calls, callbacks, oracle reads: trust-boundary seeds |
| `skeleton.md` | Signature-level control surface: orient without re-reading full source |

If `p1_fingerprinting/` is empty, run [`/fingerprint`](p1-fingerprinting.md) first. p2 has
nothing to reason from otherwise.

## Methodology

**1. Trust-boundary enumeration.** Walk every point where control or data crosses a trust
boundary: external calls, callbacks, oracle reads, privileged setters, cross-chain
messages, inline assembly. `trust_boundaries` classifies the seams (`external`,
`cross-contract`, `oracle`, `bridge`, `governance`, `diamond`/`metamorphic`, …) and the
actor lattice (`owner`, `admin`, `minter`, `pauser`, `keeper`, `liquidator`, `multisig`).
`boundary_analysis` then traces the cross-boundary paths and flags where validation is
*missing*. For each seam, state the assumption and the consequence of its violation.
`environment_audit` covers the non-code seams: deployment config, compiler/optimizer
settings, infrastructure assumptions.

**2. Invariant derivation.** `spec_reconstruction` reconstructs the protocol's checkable
properties from code + docs, bucketed by domain: `accounting` (value conservation,
solvency `totalAssets ≥ liabilities`, share monotonicity), `authorization`, `lifecycle`
(state-machine ordering), `economic` (incentive alignment). Each `InvariantEntry` carries
`id` / `description` / `category` / `related`, an `expression` (+ `expressionLang`) when
the property can be written machine-checkably, and `confidence` / `source` for provenance
(`source: "llm"` vs `""` for deterministic extraction). There is **no
`stated`/`inferred`/`broken`/`untested` status field**. The doc used to claim one, and a
filter on `entry["status"]` raises `KeyError` against every real `invariants.json`
(#2542). *Whether a test exercises an invariant* is decided in Phase 4 and recorded with
`add_untested_invariant` into `p4_manual_review/untested-invariants.json`
(`UntestedInvariants`). **That p4 artifact (not `invariants.json`) is the hand-off to
Phase 5**. It is what `manual_dynamic_analysis` reads to build the fuzz/formal target
list.

**3. Attack-tree decomposition.** `threat_tooling` clusters the surface into risk areas,
elicits attack hypotheses, and decomposes each high-value objective into sub-goals and
leaf preconditions. Objectives are concrete outcomes: *drain*, *mint on destination
without a matching burn on source*, *seize governance*, *brick*, *freeze*, *inflate*,
*censor*. Each leaf must tie back to a specific boundary/invariant and to code loci from
the fingerprint. Rank by plausibility × impact.

**4. Adversary hypotheses.** `adversary_hypotheses` runs strategic lenses the mechanical
trees miss (`collusion`, `sybil`, `principal-agent`) and ranks the candidate strategies
(`--top-k`). This is where multi-actor and incentive-level attacks surface.

**5. Review-lane prioritisation.** `review_planning` groups the surface into lanes
(control-plane, value-flow, oracle, upgradeability, composability, cross-chain,
MEV/ordering, business-logic) and orders them by risk. This ordered plan **is** what
`/review` executes. It is the load-bearing output of the phase. `checklist` localises a
protocol-specific historical-findings checklist to the code so known bug classes are not
missed. `threat_outputs` consolidates everything into the final `threat-model.json`.

**Conditional lanes.** If the fingerprint shows bridge / messaging / cross-chain, add
`cross_chain_code_scan`, `message_lifecycle_analysis`, `vm_semantic_diff`,
`config_interaction_analysis`, `oapp_integration_misuse_analysis`,
`assumption_liveness_analysis`. For complex state machines, `state_machine_analysis`. Then
`scenario_harness_generator` emits test scenarios from the modeling artifacts.

## Tools

The p2 surface is 28 tools (see the [MCP reference](../mcp-reference.md) `p2` group and
the [CLI reference](../cli-reference.md) p2 section for aliases and flags). Most producers
**fold into a shared `threat-model.json`**.

| Tool (MCP / CLI) | What it does |
|---|---|
| `trust_boundaries`, `tb` | External call sites, privilege-escalation paths, oracle deps, inline assembly. Writes `threat-model.json` |
| `boundary_analysis`, `ba` | Cross-boundary trust paths and where validation is missing. Writes `threat-model.json` |
| `environment_audit`, `ea` | Deployment config, compiler/optimizer settings, infra assumptions. Writes `threat-model.json` |
| `threat_tooling`, `tt` | Risk clusters, attack hypotheses, attack trees. Writes `threat-model.json` |
| `attack_scenarios`, `ascn` | Minimal attack-tree cut sets enumerated via clingo. Writes `attack-scenarios.json` |
| `mitigation_cutset`, `cutset` | The dual of the above: the smallest guard set that breaks every enumerated attack path, ranked by paths severed. Feeds p9 fix prioritisation and the p8 report. Writes `mitigation-cutset.json` |
| `privilege_minimization`, `least-privilege` | Capabilities a role holds that no code-enforced path requires, ranked by blast radius. Feeds the p4 access-control lane. Writes `privilege-minimization.json` |
| `review_allocation`, `ralloc` | Spend a reviewer-hour budget across `reviewQueue` so the highest-risk surface is covered first, `--budget-hours`. Feeds the p4 lane briefing. Writes `review-allocation.json` |
| `adversary_hypotheses`, `adv-hyp` | Ranked adversary hypotheses (collusion / sybil / principal-agent), `--top-k`. Writes `adversary-hypotheses.json` |
| `economic_attack_paths`, `eap` | 2.15: which economic attack SHAPES apply here — flash-loan, then move a price, then extract, and the rest — each sized to maximise net profit. Hypothesis generation, so it lands before the PoC set is chosen rather than after it (moved from p6, #3545). Writes `economic-attack-paths.json` |
| `spec_reconstruction`, `sr` | Invariants bucketed by domain, with a machine-checkable `expression` where one exists. Writes `invariants.json` (+ `threat-model.json`) |
| `prepare_invariant_expressions`, `iep` | One authoring task per invariant that carries only prose. **Phase 5 can compile only an invariant with an `expression`**, and nothing used to ask for one. Writes `invariant-expression-tasks.json` |
| `apply_invariant_expressions`, `iea` | Apply the proposed `expression`s into `invariants.json`, never clobbering one the auditor wrote |
| `expected_policies`, `exp-pol` | The *intended* policy reconstructed from NatSpec/docs into checkable expectations that feed the p4 spec-conformance lane. Writes `expected-policies.json` |
| `review_planning`, `rp` | Review lanes + risk-ordered sequencing: **the plan `/review` executes**. Writes `threat-model.json` |
| `checklist`, `cl` | Protocol-specific historical-findings checklist. Writes `checklist.json` |
| `threat_outputs`, `to` | Consolidate everything into the final `threat-model.json` |
| **Conditional: cross-chain** | `cross_chain_code_scan`, `message_lifecycle_analysis`, `vm_semantic_diff`, `config_interaction_analysis`, `oapp_integration_misuse_analysis`, `assumption_liveness_analysis`, then the world model `message_catalog`, feeding into `cross_instance_invariants` |
| **Conditional: state machines** | `state_machine_analysis`, then `scenario_harness_generator` for test scenarios |
| `design_model_check`, `dmc` | Design-level model checking: extracts the TLA+/Quint transition system with an adversary from the artefacts above, checks the temporal properties through the quint/apalache-mc/tlc seam, and emits the fairness-independent `AG(EF exit)` reachability verdict, which needs no binary. Counterexamples become p6 PoC seeds, held invariants become p5 `model-verified` seeds. Writes `design-model-check.json` |

Under [phase gating](../phases.md), `set_phase("p2")` narrows the visible surface to this
set. The load-bearing tools are the sixteen named individually, and the conditional lanes run
set. The load-bearing tools are the fourteen named individually, and the conditional lanes run
only when the fingerprint warrants them. The count and the table are the *whole* gate.
They previously stated 17 and omitted `attack_scenarios`, `expected_policies`,
`message_catalog` and `cross_instance_invariants`, so a reader treating the table as
exhaustive closed the phase with four tools unrun and unrecorded (#2540). Reconcile every
row as run / N/A / skipped before closing. `.claude/skills/p2-threat-model/checklist.md`
is generated from the live registry and is the authority if the two ever disagree.

## Outputs

All land under `audit-output/p2_threat_modeling/`. See [artifacts](../artifacts.md) for the
full field-level schema of every file.

| Artifact | Class | Key fields |
|---|---|---|
| `threat-model.json` | `ThreatModel` | `trustBoundaries`, `environmentAssumptions`, `riskClusters`, `topBugClasses`, `reviewQueue` (the p4 lane plan), `privilegeMatrix`, `hypotheses`/`attackTrees`, `externalStateDependencies` |
| `invariants.json` | `Invariants` | `accounting`, `authorization`, `lifecycle`, `economic`: each a list of `InvariantEntry` (`id`, `description`, `category`, `related`, `expression`/`expressionLang`, `confidence`, `source`). **No tested/untested field**. That lives in `p4_manual_review/untested-invariants.json` (#2542) |
| `attack-scenarios.json` | `AttackScenarios` | `scenarios` (minimal cut sets, each with its `SCN-###` `id`), `treesAnalyzed`, `truncated`: `status: skipped` when clingo is absent |
| `mitigation-cutset.json` | `MitigationCutSet` | `fixes` (the guard set, rank 1 first), `pathCoverage` (every path and what breaks it), `method`/`optimal`: `status: skipped` when there is no enumeration to cut |
| `privilege-minimization.json` | `PrivilegeMinimization` | `roles`, `excessiveGrants` (ranked by blast radius), `unverifiedRoles` (declared-only, so UNKNOWN rather than excessive) |
| `review-allocation.json` | `ReviewAllocation` | `allocations` (every locus, funded or deferred, with the drivers behind its weight), `laneBudget`, `deferred`, `coverageLimitation` |
| `adversary-hypotheses.json` | `AdversaryHypotheses` | `lensesEvaluated`, `topK`, `hypotheses` |
| `expected-policies.json` | `ExpectedPolicies` | `policies`, `policyCount`, `valueAffectingCount`: the intended behaviour the p4 spec-conformance lane diffs against |
| `economic-attack-paths.json` | `EconomicAttackPaths` | 2.15: ranked, size-optimised economic attack paths with gross/net profit, `optimalSizeUsd`, `profitable` and a severity. Moved here with the tool (#3545); its output directory followed in #3548 |
| `checklist.json` | *(no top-level class)* | Protocol-specific historical-findings checklist localised to the code |
| **Conditional lanes** | `CrossChainCodeScanReport`, `MessageLifecycleReport`, `VmSemanticDiffReport`, `ConfigInteractionReport`, `OAppIntegrationReport`, `AssumptionLivenessReport`, `MessageCatalog`, `CrossInstanceInvariants`, `StateMachineReport`, `ScenarioHarnessReport` | Cross-chain / state-machine outputs: schema per file in [artifacts](../artifacts.md) |

**Downstream consumers.** Phase 3 cross-references its static-analyzer survivors against
`threat-model.json`. Phase 4 executes `reviewQueue` and diffs the code against
`expected-policies.json`, and its lane briefing carries the excess-privilege set as
access-control leads plus the allocation's per-lane budget. Phase 5 makes executable the
invariants Phase 4 recorded as untested — and `topBugClasses` is the other half of that
same enumerate-then-drive relationship: every `22.*` row here **enumerates an incentive
surface** that p5's `incentive_sim` then exercises. A run where `incentive-simulation.json`
reports `enumeratedBy["threat-model"] == 0` exercised only the surfaces the protocol's
*type* suggested, which is a gap in this phase to close before the 4.5 economic lane is
routed, not a p5 result (#3547). Phase 7 uses the recorded trusted-admin
assumptions to dispute bounty claims. Phase 8 folds the mitigation cut-set into
`report.json`, and Phase 9 carries it as `mitigationPriority`, the coverage-ranked fix
order. See [the playbook](../phases.md).

## Subagent team

`/threat-model` delegates to the `threat-modeler` lead, which fans out (in parallel,
their work being independent) to three specialists and synthesizes their concise returns
into the phase artifacts. Each specialist is least-privilege (`Read`/`Grep`/`Glob` only).
Only the lead holds `Agent` to fan out. See [subagents](../subagents.md).

| Agent | Role |
|---|---|
| ★ `threat-modeler` (lead) | Synthesizes boundaries / invariants / trees into the review lanes that drive p3-p4 |
| `trust-boundary-mapper` | Every seam where control/data crosses a boundary + the assumption each rests on |
| `invariant-deriver` | The concrete, checkable properties the protocol must hold. Flags which are untested |
| `attack-tree-builder` | Decompose each objective into sub-goals and leaf preconditions, ranked plausibility × impact |

## Running it

The slash command opens with `set_phase("p2")`, delegates to `threat-modeler`, then reports
the top risk clusters, the core invariants (flagging untested ones), and the ranked attack
hypotheses.

```
/threat-model ./target
```

Direct CLI (folds each producer into the shared `threat-model.json`):

```bash
# from a checkout, no install: src/ on PYTHONPATH
PYTHONPATH=src python3 -m audit_core.cli trust-boundaries ./target
PYTHONPATH=src python3 -m audit_core.cli spec-reconstruction ./target   # → invariants.json
PYTHONPATH=src python3 -m audit_core.cli review-planning ./target        # → the p4 lane plan
PYTHONPATH=src python3 -m audit_core.cli adversary-hypotheses ./target --top-k 10
PYTHONPATH=src python3 -m audit_core.cli threat-outputs ./target         # consolidate
```

Or drive it tool-by-tool over MCP after `set_phase("p2")`: `trust_boundaries`, then
`boundary_analysis`, then `environment_audit`, then `threat_tooling`, then
`attack_scenarios`, then `mitigation_cutset` (which reads what `attack_scenarios`
enumerated), then `spec_reconstruction`, then `expected_policies`, then
`privilege_minimization`, then `review_planning`, then `review_allocation` (which reads the
queue `review_planning` wrote), then `checklist`, then (conditional lanes, incl.
`message_catalog` feeding into `cross_instance_invariants` on a multi-instance target), then
`threat_outputs`. Terse returns are on by default. Read the full `audit://threat-model` /
`audit://invariants` resource only when you need entry-level detail. `list_artifacts`
enumerates what landed on disk.

## What good looks like

- **Concrete, checkable invariants**, not aspirational prose. Good:
  `sum(shares) * pricePerShare == totalAssets` (category `accounting`),
  `mint(dst) ⇒ matching burn(src)` for a bridge (`lifecycle`), and
  `onlyRole(PAUSER) can call pause()` (`authorization`). Bad: "the protocol should
  remain solvent". That is a goal, not a property a fuzzer or human can test.
- **Attack-tree leaves that name loci.** *Objective: drain vault*, then *manipulate share
  price*, then *inflate `totalAssets` via a donated ERC-20 balance before first deposit*,
  then leaf: `deposit()` reads `token.balanceOf(this)` with no virtual-shares offset
  (`Vault.sol:L#`). Each leaf points at code Phase 4 can open directly.
- **A risk-ordered review queue.** Lanes sequenced by risk (e.g. oracle-pricing and
  accounting ahead of code-hygiene for a lending protocol) with a rationale per lane. This
  *is* the plan `/review` executes.
- **The untested-invariant list is explicit**: recorded in Phase 4 with
  `add_untested_invariant`, so it hands cleanly to Phase 5.
- **Trusted-by-design is separated from trust bug.** Admin power that is intended is
  recorded as an assumption (so Phase 7 can dispute a "centralization" bounty claim), not
  filed as a boundary violation.

## Gotchas

- **Invariants must be concrete and checkable**: something a fuzzer or a human can test.
  Note which are untested as you go and record them in Phase 4 with
  `add_untested_invariant`. `invariants.json` has nowhere to put that flag. Aspirational
  prose is not an invariant.
- **Distinguish "trusted by design" from "trust bug."** Admin omnipotence that the design
  intends is an *assumption to record*, not a finding. Record it so
  [severity](../severity-model.md) can dispute bounty claims later.
- **`review_planning` output is load-bearing**. Phase 4 executes the `reviewQueue`
  verbatim. A shallow or mis-ordered plan quietly degrades the whole manual review.
- **Run the conditional lanes only when the fingerprint warrants them.** Cross-chain and
  state-machine tools are heavy. Gating them on the fingerprint keeps the surface small.
- **Orient on `skeleton.md`, not full source.** Tie each hypothesis to a locus, but open a
  full function body only where a tree leaf sends you.
- **Tools degrade gracefully, but not all of them say so.** `attack_scenarios` records a
  real `skippedReason` when clingo is absent. `threat_tooling` does **not**: `ThreatModel`
  has no `skippedReason` field, so a missing threagile/pytm only logs "not found,
  skipping" and contributes zero risk clusters. An empty `riskClusters` from a missing
  binary is indistinguishable from a genuinely clean run (#2558). Reconcile it against
  `tools_report` (or `/doctor`) before treating a thin `threat-model.json` as complete. A
  skip is normal. Surface it explicitly and keep going.

## See also

- [Phase 1 fingerprinting](p1-fingerprinting.md), the input map this phase reasons from
- [Phase 3 automated triage](p3-automated-triage.md), which cross-references analyzer survivors against this threat model
- [The 11-phase playbook](../phases.md), [MCP reference](../mcp-reference.md), [CLI reference](../cli-reference.md)
- [Artifacts](../artifacts.md), field-level schema of every p2 output
- [Subagents](../subagents.md), the `threat-modeler` team and tool scoping
- [Severity model](../severity-model.md), which consumes the recorded trusted-admin assumptions
