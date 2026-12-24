# MCP tool reference

The exhaustive catalog of the **278 `mcp__audit-core__*` tools** the audit-core
MCP server registers, grouped by their phase gate. This is the companion to the
[tool surface](tool-surface.md) overview. That doc explains the model (two
front-ends, gating, terse returns, the skeleton); this one names every tool.
For the CLI twin of each tool see the [CLI reference](cli-reference.md), for the
per-phase playbooks [phases](phases.md), and for the `*_scan` producers
[detectors](detectors.md).

## How the server is wired

`audit-core-mcp` (equivalently `python -m audit_core.mcp_server`) is an MCP
server declared in `.mcp.json` and approved on first run. It registers one
tool per core CLI subcommand. Every tool calls the same orchestrator function
as the matching `audit-core <subcommand>`, so a result is identical whichever
front-end drives it. In an MCP client the tools appear namespaced as
`mcp__audit-core__<tool>` (e.g. `mcp__audit-core__scan_all`); this doc drops
the prefix in tables.

The framework makes no generative-model calls of its own. Each tool is a
deterministic producer that writes a JSON (+ rendered Markdown) artifact under
`audit-output/p{N}_{phase}/` and returns a result. *You*, the agent, are the
reasoning layer that sequences the tools, reads the artifacts, and decides the
next step. Startup and environment knobs (output dir, `PYTHONPATH`, API keys for
the external data-source servers, pre-gating) are covered in
[configuration](configuration.md).

### While a tool runs

Tools run one at a time, on a thread of their own (`audit_core.mcp_worker`). The
server therefore keeps answering during a long one: pings, resource reads, and the
tools that only read or select (`phase_status`, `list_artifacts`, `list_tool_groups`,
`set_phase`, `set_verbosity`, `list_external_servers`, `check_external_server_env`).
A second tool waits for the first. When the client disconnects, the server finishes
the tool that is running before it stops, so no artifact is cut off.

### Clients and protocol versions

The server uses version 2 of the MCP SDK and speaks the 2026-07-28 protocol as well as
the older ones that begin with a handshake. The phase a client selects is kept per
client: over stdio there is one, over HTTP it belongs to the session. The 2026-07-28
protocol has no sessions, so there it belongs to the token, and agents that share a
token share their phase. A request body over HTTP may have 4 MiB; a target is uploaded
with `PUT /targets/<name>` and has its own limit.

## Managing the surface

278 tools is far more than any one phase needs. Three controls keep an
agent-driven, multi-phase run lean; they are the token-economy rationale for the
whole surface and are documented in full in the [tool surface](tool-surface.md).

### Phase gating

Every tool is tagged into a group by the `Phase N` marker in its docstring:
one group per phase (`p0`..`p10`), an always-on `core` group of cross-phase
utilities, and (because Phase 3 alone owns 74 source-level scanners) four
**`p3-scan:*` sub-groups** that bucket those scanners by vulnerability domain so
`p3` itself stays a small orchestration set.

| Selector | Effect |
|---|---|
| `set_phase("p3")` | Narrow the live registry to Phase 3 orchestration + `core` (the scanners hide) |
| `set_phase("p3-scan:erc")` | Expose just the ERC-family scanners + `core` |
| `set_phase("p1,p2")` | Two phases at once (comma/space-separated) |
| `set_phase("all")` | Restore the full 278-tool surface |

The selector accepts a phase (`p0`..`p10`), a sub-group (`p3-scan:core`,
`p3-scan:erc`, `p3-scan:aa`, `p3-scan:crypto`, or `p3-scan` for all four),
`core`, or `all`. Gating is opt-in and non-destructive: nothing is deleted,
a hidden tool is one `set_phase` away, and the client is notified
(`tools/list_changed`). **`core` is always on**, so `set_phase`, `set_verbosity`,
`list_tool_groups`, `list_artifacts`, and `validate` never strand.
**`scan_all` lives in `p3`, not `p3-scan`**, so it stays visible under
`set_phase("p3")` and still runs every scanner.

- **`list_tool_groups`** prints every group with its tool count and marks the
  active ones.
- The same gating happens at startup from `--phase p3` /
  `AUDIT_CORE_MCP_PHASES=p3`.

### Terse returns

Every tool writes its artifact to disk and returns a result. Echoing the
whole artifact each time is expensive over a long run (the same
`static-analysis.json` re-returned in full by every scan). In terse mode a
tool instead returns a compact envelope (scalars kept, lists collapsed to their
length, `runs[].findings` rolled up to `_findingsTotal`) plus the artifact's
resource URI:

```json
{ "summary": { "…counts, list-lengths…": 0, "_findingsTotal": 12 },
  "resource": "audit://static-analysis.json",
  "artifact": "p3_automated_triage/static-analysis.json" }
```

- **`set_verbosity("terse")` / `set_verbosity("full")`** toggles it per session.
- **`AUDIT_CORE_MCP_TERSE=1`** (set in this repo's `.mcp.json`) / `--terse`
  starts terse. Default is `full` when nothing sets it.

This repo ships terse-on; read the full JSON via the resource URI **only when you
need finding-level detail**.

### Reading artifacts via resources

Artifacts are plain JSON on disk under `audit-output/p{N}_{phase}/`, and also
exposed by the server as resources at `audit://<name>` (e.g.
`audit://fingerprint.json`, `audit://static-analysis.json`).

- **`list_artifacts`** enumerates every known artifact with its phase,
  description, `audit://` URI, and whether it exists yet.
- An MCP client reads a resource by its URI (in Claude Code, via the
  `ReadMcpResource` tool). In terse mode this is the deliberate second step: the
  tool call returns the digest + URI; you read the resource only for the detail.

## Tool catalog

One subsection per group, in phase order. Every tool below appears exactly once;
names match the live registry.

### `core`: always on (26)

Cross-phase utilities that survive every `set_phase`.

| Tool | What it does |
|---|---|
| `check_external_server_env` | Check which external MCP servers have their required env vars set |
| `export_sarif` | Export findings as SARIF 2.1.0 and return the document |
| `list_artifacts` | List all pipeline artifacts with phase, description, `audit://` URI, and existence status |
| `list_external_servers` | List the complementary external MCP servers (tiered catalogue), phase-gated like the internal tools: follows `set_phase` or an explicit `phase=` filter |
| `list_tool_groups` | List the tool groups (audit phases + p3 scanner sub-groups) and which are active |
| `load_config` | Load the `.audit-core.toml` project config for a repo |
| `pack_bridge` | Turn a non-EVM pack's `findings.json` into p4 findings and p6 candidates; `pack_verify` validates them |
| `phase_status` | What each phase still has open for the phase-order gate: expected vs accounted (ran / skipped / degraded / waived) and the tools still open |
| `phase_waive` | Record a tool as not applicable to this target, with a reason, so its phase can close. `tool="*"` waives everything still open in the phase |
| `record_specialist` | Record how one of a phase's specialist lanes was covered: `dispatched`, `lead` (the lead did that lane's work itself), or `not_applicable` with a note. `phase_status` reports what is still unaccounted; recording never blocks the phase |
| `record_tool_defect` | Record an audit-core defect found and fixed mid-run: the tool, both framework revisions, the regression test, and every artefact the fix invalidated. Returns the CLI argv to re-run the corrected tool in a fresh interpreter, because this server is still holding the pre-fix modules |
| `review_diff` | PR-native diff review: run the curated detectors over a diff and hunk-anchor findings to changed lines |
| `run_pipeline` | Run the automated pipeline (phases 0 to 3) end to end and return a summary |
| `set_phase` | Narrow the visible MCP tools to an audit phase (or restore the full set) |
| `set_verbosity` | Set how much each tool returns: `full` or `terse` |
| `tools_report` | Report which optional external tools are installed on PATH |
| `bugbench` | Score completed runs against a corpus of **real labelled bugs**: L-class recall, per-tool attribution, false-positive budget. Recall is reported as a range; weak matches go to an adjudication queue rather than being counted (#3305) |
| `attribution` | Trace the findings that survived p7 back to the p1 to p6 tools that produced them, over one or many runs, writes `attribution.json` |
| `engagement_mode` | Record the engagement mode (`formal`, `bounty`, `pr-diff`), which decides what `phase_status` waives |
| `pack_verify` | Run the PoC of a bridged pack finding and issue the receipt that makes it a validated finding |
| `token_usage` | Add up the tokens an audit's agent sessions used, subagents included, writes `token-usage.json` |
| `release_benchmark` | Recall, precision and cost per verified High/Medium of a release, compared with earlier ones, writes `release-benchmark.json` |
| `runner_doctor` | Check that this server can audit offline and contains a hostile target, by doing it |
| `reviewer_cards` | One triage card per finding for a human reviewer's inbox, bound to its evidence by digest, writes `reviewer-cards.json` |
| `reviewer_decisions` | Apply the signed decisions of that inbox to the triaged findings, writes `reviewer-decisions.json`. Needs `AUDIT_CORE_REVIEWER_KEY` |
| `validate` | Validate `audit-output` artifacts for schema and cross-phase drift |

### `p0`: Scoping (13)

`p0_scoping/`: establish the engagement's ground truth before any analysis.

| Tool | What it does |
|---|---|
| `engagement_source` | 0.0: Record the bounty competition link + resolved GitHub repo, writes `scope.json` (`source` block) |
| `scope_recon` | 0.1: Auto-populate `scope.json` from a repository |
| `provenance_check` | 0.2: Verify commit, submodules, vendored deps, build reproducibility |
| `target_profile` | 0.3: Build `target-profile.json` from repo analysis and `scope.json` |
| `effort_estimate` | 0.5: nSLOC × complexity staffing model, writes `effort-estimate.json` |
| `deployment_set` | 0.6: Enumerate proxies, factories, and instances, writes `deployment-set.json` |
| `sbom` | 0.7: Lockfile & remapping ingestion, writes `sbom.json` |
| `engagement_terms` | 0.8: Rules-of-engagement capture + RoE gate, writes `engagement-terms.json` |
| `build_targets` | 0M: Fold per-target `scope.json` files into a roll-up, writes `targets.json` |
| `intake` | 0.9: Kickoff questionnaire + documentation-readiness gate, writes `intake.json` |
| `scope_conflicts` | 0B: Semi-automated scope reconciliation: out-of-scope conflicts, dependency scope |
| `scope_signoff` | 0C: Client scope sign-off: agreed in-scope set, out-of-scope acknowledgements |
| `rule_equivalence` | 0.10: Check the packaged Datalog rule packs against their golden models, and against Soufflé when `logos` has it, writes `rule-equivalence.json`. A toolchain pre-flight, so it takes no upstream artifact |

### `p1`: Fingerprinting (32)

`p1_fingerprinting/`: what the system is, who can do what, where value moves,
and which code to read first. The heaviest phase for orientation tooling.

| Tool | What it does |
|---|---|
| `environment_setup` | 1.1: Detect compiler, build system, test framework; run build + tests |
| `surface_scan` | 1.2.1: Protocol category, scope, ERCs, nSLOC, inheritance |
| `control_plane_scan` | 1.2.2: Privileged roles, auth model, access-control patterns |
| `value_flow_scan` | 1.2.3: Token surface, custody, fees, MEV exposure |
| `dependency_scan` | 1.2.4: External dependencies, lifecycle risks, coverage gaps |
| `test_scan` | 1.2.5: Existing test-suite analysis, coverage baseline |
| `composability_scan` | 1.2.6: Aggregate composability scan |
| `integration_packs_scan` | 1.2.6: Version-specific integration hazards |
| `permit2_scan` | 1.2.6: Permit2 allowance / signature-transfer exposure |
| `return_value_assumptions` | 1.2.6: Detect unchecked / mishandled external-call return values |
| `token_compatibility_matrix` | 1.2.6: Per-function token weird-behaviour compatibility matrix |
| `metadata_fingerprint` | 1.3.1: Compiler metadata fingerprinting per contract |
| `selector_fingerprint` | 1.3.2: Function-selector collision & shadow detection |
| `abi_fingerprint` | 1.3.3: ABI-level fingerprinting for known vulnerability patterns |
| `structural_fingerprint` | 1.3.4: AST structural fingerprinting for code similarity |
| `similarity_fingerprint` | 1.3.5: Cross-contract similarity detection |
| `fingerprinting_questions` | 1.4: Attack-surface questions: lifecycle, timing, encoding, invariants |
| `forge_coverage` | 1.5.1: Forge test coverage analysis |
| `hardhat_coverage` | 1.5.2: Hardhat test coverage analysis |
| `doc_recon` | 1.6: Previous audits, related exploits, spec-drift, git history |
| `source_level_arch_viz` | 1.7.1: Call graphs, inheritance graphs, sequence diagrams |
| `storage_layout_viz` | 1.7.2: Storage-layout extraction and upgrade baseline |
| `storage_layout_diff` | 1.7.2 ext: Diff two storage-layout JSONs for upgrade safety |
| `storage_slot_map` | 1.7.2 ext: Symbolic storage-slot map (declared + assembly + ERC-7201), non-vacuous on namespaced storage |
| `bytecode_arch_viz` | 1.7.3: Bytecode-level CFGs and decompilation |
| `graph_analysis` | 1.7.5: Parse visualization graphs, extract structural facts, cross-reference |
| `read_only_reentrancy` | 1.7.6: Read-only reentrancy surface map |
| `zk_provenance` | 1.9: ZK verifier-key / ceremony provenance (taxonomy 16.6) |
| `erc_compliance` | ERC compliance matrix |
| `fork_delta` | Identify forks of canonical upstreams and diff the delta |
| `skeleton` | Signature-level source skeleton: every contract/interface/module with bodies elided |
| `value_flow_completeness` | 1.2.4: Negative-space value-flow analysis: what should move but cannot |

### `p2`: Threat modeling (28)

`p2_threat_modeling/`: trust boundaries, invariants, attack trees, and the
risk-prioritised review lanes that drive the rest of the audit.

| Tool | What it does |
|---|---|
| `trust_boundaries` | 2.1.1: External calls, privilege, oracles, assembly |
| `attack_scenarios` | 2.1: Enumerate minimal attack-tree cut sets via clingo (search + optimization) |
| `mitigation_cutset` | 2.12: Minimal mitigation cut-set over the enumerated attack paths (the remediation dual of the attack tree) |
| `privilege_minimization` | 2.13: Least-privilege minimization over the role/capability model |
| `review_allocation` | 2.14: Allocate a finite review budget across the review queue (`budget_hours`) |
| `boundary_analysis` | 2.1.2: Cross-boundary trust paths and risk surfaces |
| `environment_audit` | 2.1.3: Deployment config, compiler, and infra risks |
| `threat_tooling` | 2.1.4: Risk clusters, hypotheses, attack trees |
| `adversary_hypotheses` | 2.1.7: Adversary-hypothesis elicitation (class 22.3 / 22.6 / 22.8) |
| `review_planning` | 2.2: Lane assignments, sub-phase ordering |
| `spec_reconstruction` | 2.3: Invariants, flow specs from code + docs |
| `prepare_invariant_expressions` | 2E: Prepare invariant-expression authoring tasks (prepare step) |
| `apply_invariant_expressions` | 2E: Apply proposed invariant expressions into `invariants.json` (apply step) |
| `threat_outputs` | 2.4: Final threat-model consolidation |
| `vm_semantic_diff` | 2.5: Detect boundary-condition mismatches between chains |
| `message_lifecycle_analysis` | 2.6: Replay, ordering, and duplication edge cases |
| `config_interaction_analysis` | 2.7: Config surfaces, precedence, era transitions, in-flight safety |
| `oapp_integration_misuse_analysis` | 2.8: Hostile OApp scenarios, assumption checks, harness ideas |
| `assumption_liveness_analysis` | 2.9: Weird-condition scenarios, operational failures, recovery friction |
| `scenario_harness_generator` | 2.10: Create test harnesses from prior threat-modeling artifacts |
| `state_machine_analysis` | 2.11: Extract state enums, transitions, guards; detect lifecycle risks |
| `design_model_check` | 2.13: Design-level model checking: extract the transition system with an adversary, check the temporal properties (solved by `logos`), emit the keyless AG(EF exit) reachability verdict, hand counterexamples to p6 and model-verified invariants to p5 (`design-model-check.json`) |
| `cross_chain_code_scan` | Cross-chain code scan: patterns, config surfaces, OApp features, bug candidates |
| `checklist` | Historical-findings checklist localised to the code |
| `expected_policies` | 2.4: Reconstruct the intended policy from NatSpec + docs into checkable expectations |
| `message_catalog` | 2: Typed cross-chain message catalog (srcFn to payload to dstHandler) with delivery semantics |
| `cross_instance_invariants` | 2: Cross-instance invariant schemas for a multi-instance (cross-chain) target |
| `economic_attack_paths` | 2.15: Economic attack-path search (sized multi-step paths). Hypothesis generation, so it runs before the PoC set is chosen |

### `p3`: Automated triage (20 + 74 scanners)

`p3_automated_triage/`: run the analyzers, fold their findings into
`static-analysis.json`, and triage true positives from noise. This subsection
lists the orchestration tools; the 74 source-level scanner tools are gated into
the four `p3-scan:*` sub-groups below.

| Tool | What it does |
|---|---|
| `standard_static_analyzers` | 3.1: Standard analyzers + custom patterns + bytecode + visualization |
| `mythril_analysis` | 3.1: Mythril symbolic execution as its own opt-in pass -- it dominates p3 wall-clock, so it is split out of `standard_static_analyzers` rather than pushing that tool past the MCP timeout |
| `circomspect_analysis` | 3.1.74: circomspect over the target's Circom circuits -- with `circom_scan` (its toolchain-free floor, in `p3-scan:crypto`) one of the two passes that read circuit *constraints*; the other ZK detectors read the Solidity verifier |
| `custom_pattern_matching` | 3.1.2: Custom pattern matching (Semgrep categories, CodeQL, custom Slither) |
| `bytecode_evm_analysis` | 3.1.3: Bytecode / EVM analysis (Heimdall, Mythril bytecode) |
| `viz_arch_extraction` | 3.1.4: Visualization & architecture extraction, writes `visualizations.json` |
| `reentrancy` | 3.1.4: Read-only and cross-function reentrancy |
| `smtcheck` | 3.1.6: solc's built-in SMTChecker (CHC / BMC) over the sources; folds per-line overflow / underflow / divByZero / out-of-bounds / reachable-assert rows into `static-analysis.json` |
| `scan_all` | 3.1.26: Run every source-level detector pass and merge into `static-analysis.json` |
| `triage_workflow` | 3.2: Full triage pipeline: workflow, then cross-ref, then FP classification, then output |
| `cross_referencing` | 3.2.2: Cross-reference findings against the threat model, writes enriched `triage.json` |
| `fp_classification` | 3.2.3: False-positive classification, writes enriched `triage.json` |
| `triage_output` | 3.2.4: Final risk-ordered manual-review queue, writes `triage.json` |
| `monotonicity` | 3.2.7: Per-variable monotonicity over the transition relation; Houdini candidates, p4 name/behaviour leads, p10 monitor seeds. A wrapping pragma skips the contract rather than reporting a direction an overflow breaks |
| `correlate` | 3: Declarative triage promotion: correlate findings ⋈ threat model (promote/needs-review/blocked with provenance), writes `correlation.json` |
| `known_exploit_matching` | 3.2 ext: Match pipeline artifacts against known historical DeFi exploits |
| `coverage_analysis` | 3.3: Line / branch / function coverage gaps |
| `solql_query` | 3.2.5: SolQL-lite declarative detectors over the AST fact schema (reentrancy, missing access control, unchecked transfer), each finding carrying the facts its rule fired on, writes `solql.json` and folds into `static-analysis.json` |
| `negative_space` | 3.2.6: The missing-mechanism family derived by negation-as-failure (stuck value, permanent lock, dead write, uninitialized read, unguarded sink, missing staleness check, unpausable mutation), writes `negative-space.json` and folds into `static-analysis.json` |
| `detector_benchmark` | 3.4: Precision / recall of every source-level detector over the built-in labeled corpus |

#### The `p3-scan:*` scanner sub-groups (74)

Each scanner is a `*_scan` producer that folds into `static-analysis.json`;
`scan_all` runs 64 of them at once. They are bucketed by domain so you can opt into
a targeted re-run (`set_phase("p3-scan:aa")`) without the other 59 in the
prompt. The emitted shapes, severities, and per-detector logic live in
[detectors](detectors.md). The names below are the handles.

**`p3-scan:core`** (41) covers general Solidity vuln classes:
`access_scan`, `accrual_scan`, `arithmetic_scan`, `array_length_scan`,
`balance_scan`, `bridge_scan`, `callback_auth_scan`, `codeless_call_scan`,
`conservation_scan`, `context_hazard_scan`, `dos_scan`, `effect_scan`,
`emergency_scan`, `encoding_scan`,
`ethvalue_scan`, `gas_scan`, `gasparam_scan`, `governance_scan`,
`identifier_scan`, `interval_scan`, `l2_scan`, `lowlevel_scan`, `mev_scan`,
`oracle_guard_scan`, `oracle_scan`, `pause_coverage_scan`, `pragma_scan`,
`proxy_scan`, `randomness_scan`, `rounding_scan`, `selfdestruct_scan`,
`slippage_scan`, `slot_alias_scan`, `spec_conformance_scan`, `storage_scan`,
`storage_copy_scan`, `stuck_value_scan`,
`taint_scan`, `unicode_scan`, `validation_scan`, `vrf_scan`.

**`p3-scan:erc`** (13) covers token / vault / permit / signature standards:
`async_vault_scan`, `erc20_scan`, `erc2771_scan`, `erc3009_scan`,
`erc777_scan`, `nft_scan`,
`permit_scan`, `signature_scan`, `tba_scan`, `token_scan`,
`token_standard_scan`, `vault_scan`, `xerc20_scan`.

**`p3-scan:aa`** (7) covers account-abstraction & smart accounts:
`aa_ext_scan`, `aa_scan`, `account_compat_scan`, `account_sig_scan`,
`eip7702_scan`, `modular_account_scan`, `safe_module_scan`.

**`p3-scan:crypto`** (13) covers precompiles / ZK / hooks / cross-chain / restaking
plus the EVM-opcode-semantics passes:
`attested_settlement_scan`, `blob_scan`, `checkpoint_scan`, `circom_scan`, `code_hygiene_scan`,
`fiat_shamir_scan`, `hook_scan`, `intent_scan`, `precompile_crypto_scan`,
`process_defect_scan`, `restaking_scan`, `transient_scan`, `vyper_scan`.

### `p4`: Manual review (17)

`p4_manual_review/`: the human-in-the-loop lanes and the finding-recording
tools. The `prepare_*` / `apply_*` pair implements the propose-then-commit flow:
`prepare_finding_proposals` builds the work-queue tasks, you draft, and
`apply_finding_proposals` writes them into `findings.json`.

| Tool | What it does |
|---|---|
| `review_prep` | 4A: Automated review prep: transfer sites, auth surface, CVEs, upgrade checks, gas patterns |
| `review_workspace` | 4B: Accounting equations, diff targets, MEV surface, fuzz scaffolds, cross-contract accounting |
| `lifecycle_review` | 4.6: Lifecycle-state review lane |
| `async_composition` | 4.8: Async-composition review lane |
| `business_logic_review` | 4.15: Business-logic / spec-conformance review lane |
| `prepare_finding_proposals` | 4C: Prepare finding-proposal tasks from the review work-queue (prepare step) |
| `apply_finding_proposals` | 4C: Apply your proposed findings into `findings.json` (apply step) |
| `add_finding` | 4C: Record a manual-review finding, writes `findings.json` |
| `add_suspicious_site` | 4C: Record a suspicious code site, writes `suspicious-sites.json` |
| `add_untested_invariant` | 4C: Record an untested invariant, writes `untested-invariants.json`. Carry `expression` when you can: it is the only form Phase 5 can fuzz |
| `prepare_untested_invariant_expressions` | 4C: Prepare expression-authoring tasks for the invariants a review lane recorded (prepare step) |
| `apply_untested_invariant_expressions` | 4C: Apply proposed expressions onto `untested-invariants.json` (apply step) |
| `promote_to_exploit_candidate` | 4C: Promote a finding to exploit candidate, writes `exploit-candidates.json`. `pocPath` binds a PoC you wrote yourself, anywhere in the target's test tree. `bugCondition` lets `exploit_prep` search for the triggering input |
| `surface_sweep` | 4: Enumerate every downstream consequence of each attacker-controlled / privileged entrypoint |
| `lane_briefing` | 4: Per-lane briefing derived from this target's source, with the `file:line` that produced each lead |
| `lane_convergence` | 4: Cluster findings that several lanes reached independently, so convergence is visible |
| `merge_lane_shards` | 4.18: Fold every per-lane shard into the shared p4 artefacts as the single writer |

### `p5`: Dynamic analysis (27)

`p5_dynamic_analysis/`: turn invariants into runnable fuzz/formal/mutation
harnesses and drive them. The `5B` cluster wraps the formal/symbolic tools; each
no-ops with a `skippedReason` when its binary is absent.

| Tool | What it does |
|---|---|
| `test_prep` | 5A: Existing-suite analysis, invariant discovery, differential scaffolds |
| `test_workspace` | 5B: Handler scaffolds, fuzz campaigns, adversarial mocks |
| `derive_invariants` | 5: Derive ranked candidate invariants + harness skeletons from the taxonomy rules (`invariant-derivation.json`) |
| `temporal_invariants` | 5: Lower the design-level temporal properties onto the code, reusing the modelcheck property vocabulary (`temporal-invariants.json`) |
| `consolidate_invariants` | 5: Merge the invariants stated across p1/p2/p4/p6 into one evidence-ranked set (`invariants-consolidated.json`) |
| `invariant_discharge` | 5: Statically discharge the derived invariants with z3 (tautology/contradiction/contingent + CHC preservation). A call term with a callee guarantee from `interface-contracts.json` is modelled by that guarantee instead of an unconstrained fresh real, and the verdict says which trust assumption it rests on |
| `interface_contracts` | 5: Pair every recorded assumption with the callee guarantee it needs; discharge internal callees, surface external ones as residual trust assumptions (`interface-contracts.json`) |
| `bridge_contracts` | 5: Frame the cross-chain bridge interface as an assume-guarantee pair and report each destination assumption the source never guarantees (`bridge-interface-contracts.json`) |
| `invariant_suite` | 5B: Compile the consolidated invariants into fuzz (foundry/echidna) + formal (halmos) harnesses, asserting only what is machine-checkable (`invariant-suite.json`) |
| `prepare_invariant_repairs` | 5B: For each invariant that did not compile, give the agent the `solc` error to correct (at most 2 attempts) |
| `apply_invariant_repairs` | 5B: Take the corrected expressions and compile again; what still fails is recorded as dropped |
| `concolic_seeds` | 5B.9: Solve for inputs crossing the branches a fuzz campaign never reached; a plateau needs a supplied coverage series, and no-history is reported as its own state |
| `halmos_check` | 5B: Generate and run Halmos symbolic property tests |
| `certora_prep` | 5B: Scaffold a Certora CVL spec + conf and run the prover |
| `scribble_arm` | 5B: Derive Scribble annotations and run `scribble --arm` |
| `formal_verify` | 5B: Run the available EVM formal tools and merge one verdict |
| `test_results` | 5C: Collect and aggregate test results from all lanes; also runs the generated suite under Foundry's built-in invariant fuzzer (`forge test`) as the baseline property-fuzzing campaign for a Foundry-project target (`skip_tools` collects only pre-existing files) |
| `incentive_sim` | 5D: Incentive / agent-strategy simulation (bug class 22) |
| `fork_test` | 5.2: Fork testing |
| `mutation_test` | 5.10: Mutation testing: measure test-suite adequacy |
| `invariant_kill_rate` | 5.10b: Mutation kill-rate of the generated invariants (the derivation layer's score) |
| `gas_dos_test` | 5.11: Dynamic gas & DoS testing |
| `two_instance_harness` | 5: Scaffold the two-instance adversarial cross-chain harness |
| `reference_differential` | 5.11: Reference-implementation differential: the target's math re-implemented in exact Python and diffed; the oracle is the other implementation, so no invariant is needed. Math libraries (integer and decimal float) are checked without a reference to write |
| `differential_harness` | 5B.5: Weird-token differential harness: same call against baseline vs fee-on-transfer/rebasing/blocklist mocks, replaying the `scenario_seeds` sequences when they exist |
| `metamorphic` | 5B.6: Metamorphic relations: split-equivalence (f(a+b) vs f(a);f(b)), order-independence (independent ops commute), replay-idempotence (a consumed op replayed is a no-op), accrual-order (accruing just before an op equals accruing just after it) |
| `scenario_seeds` | 5B.8: Compile the p2 attack scenarios into ordered fuzz seed sequences; a scenario that cannot be lowered is reported, not dropped |
| `two_instance_harness` | 5: Scaffold the two-instance adversarial cross-chain harness, carrying `bridge-interface-contracts.json`'s mismatches as named witness scenarios |
| `differential_harness` | 5B.5: Weird-token differential harness: same call against baseline vs fee-on-transfer/rebasing/blocklist mocks |
| `metamorphic` | 5B.6: Metamorphic (split-equivalence) relations: f(a+b) vs f(a);f(b) |

### `p6`: Exploit development (12)

`p6_exploit_development/`: turn confirmed findings into compiling PoCs, compose
chains, and prove economic viability. `prepare_author_fields` /
`apply_author_field_proposals` is the propose-then-commit pair for PoC author
prose.

| Tool | What it does |
|---|---|
| `exploit_prep` | 6A: Exploit prep: candidates with economics templates |
| `exploit_validation` | 6B: Red-team checklists, compilation, incentive screens |
| `prepare_author_fields` | 6C: Prepare the author-field drafting tasks (prepare step) |
| `apply_author_field_proposals` | 6C: Apply your drafted author fields (apply step) |
| `validated_findings` | 6C: Promote candidates, assemble `validated-findings.json` |
| `profitability_ledger` | 6.3: Attack-cost vs attack-profit per trust assumption |
| `exploit_chains` | 6.7: Chained / multi-step exploit construction |
| `optimal_exploit_chains` | 6.7: Impact-optimal exploit-chain composition via clingo ASP (search + optimization) |
| `chora_sweep` | 6D: Bad debt over many blocks, simulated by Chora and reproduced with Foundry |
| `economic_modeling` | 6D: Profitability, liquidation cascades, governance cost, MEV, token emission |
| `prepare_refutations` | 6: Prepare self-refutation tasks: safe/benign conclusions to falsify (prepare step) |
| `apply_refutations` | 6: Apply refutation verdicts (falsified becomes re-open) into `refutations.json` (apply step) |

### `p7`: Severity triage (7)

`p7_severity_triage/`: calibrate impact × likelihood to a defensible final
severity. `prepare_severity_decisions` / `apply_severity_decisions` is the
propose-then-commit pair.

| Tool | What it does |
|---|---|
| `severity_prep` | 7A: Impact pre-fill, confidence scoring, platform rubrics |
| `severity_calibration` | 7B: Chain detection, condition annotation, design vs impl |
| `prepare_severity_decisions` | 7C: Prepare severity-decision tasks (prepare step) |
| `apply_severity_decisions` | 7C: Apply your proposed final severities (apply step) |
| `severity_triage` | 7C: Final severity judgment, writes `triaged-findings.json` |
| `economic_optimum` | 7D: Optimal attack portfolio under a capital budget via `logos` (knapsack) |
| `exploit_frontier` | 7E: Pareto frontier over the exploit set (profit up, capital down, detectability down); an unpriced chain is reported unranked, never priced at zero. Ranks PoC-proven single-step findings beside the composed chains |

### `p8`: Reporting (8)

`p8_reporting/`: assemble the client-ready report.
`prepare_report_writeups` / `apply_report_writeups` is the propose-then-commit
pair for finding prose. Run outward-facing output through the redaction guard
first (see [reporting](reporting.md)).

| Tool | What it does |
|---|---|
| `report_prep` | 8A: Finding IDs, pre-filled write-ups, platform template |
| `report_validation` | 8B: Hardening checks, completeness, packaging, compliance, disputes |
| `prepare_report_writeups` | 8C: Prepare report-writeup tasks (prepare step) |
| `apply_report_writeups` | 8C: Apply your drafted report prose (apply step) |
| `report_write` | 8C: Exec summary, polished findings, platform format, disputes |
| `bug_reports` | 8D: One Immunefi-structured submission per PoC-backed finding |
| `coverage_dashboard` | 8: Merge static / coverage / manual / fuzz / mutation / monitor / invariant signals into one per-contract matrix, writes `coverage.json` |
| `disclosure` | 8.6: Disclosure & embargo plan |

### `p9`: Remediation (6)

`p9_remediation/`: verify that fixes on a fix-branch resolve each finding's
root cause without regressions. `prepare_rootcause_verdicts` /
`apply_rootcause_verdicts` is the propose-then-commit pair for fix-review
verdicts.

| Tool | What it does |
|---|---|
| `remediation_check` | 9A: Fix verification, deployment, operational readiness |
| `autofix_patch` | 9.6: Mechanical remediations as unified diffs, emitted for review and NOT applied; a rule fires only where a finding names its class |
| `remediation_review` | 9B: Semi-automated fix-diff review: classify fixes, regression risk, incomplete fixes |
| `prepare_rootcause_verdicts` | 9: Prepare fix-review tasks (prepare step) |
| `apply_rootcause_verdicts` | 9: Apply your fix-review verdicts (apply step) |
| `remediation_finalize` | 9C: Per-finding status, residual risk, sign-off, writes `remediation.json` |

### `p10`: Monitoring (8)

`p10_monitoring/`: post-deployment monitoring, IR runbook, and re-audit
triggers.

| Tool | What it does |
|---|---|
| `monitoring_setup` | 10: Post-deployment monitoring, incident response & continuous audit |
| `invariant_monitor` | 10.6: Lower each p2 invariant to a per-block runtime monitor firing on its violation, writes `monitor-patterns.json` |
| `exploit_monitor` | 10.7: Lower each demonstrated p6 exploit to a correlated on-chain detection pattern, writes `monitor-patterns.json` |
| `monitor_compile` | 10.8: Compile the monitor patterns to Forta / Defender / Tenderly configs, writes `compiled-monitors.json` |
| `monitor_scaffold` | 10B: Emit runnable monitoring scaffolds (Forta / Defender / Tenderly / CI) under `scaffolds/` |
| `monitor_finalize` | 10C: Populate ownership, incident response, bug bounty, thresholds, writes `monitoring.json` |
| `monitor_placement` | 10.9: Monitor set covering the most value flow within a cost budget; splits "no monitor names this flow" from "the budget did not reach it" |
| `reaudit_delta` | 10: Incremental re-audit delta scoped to the git diff and its reverse-dependency closure, writes `reaudit-delta.json` |

## CLI and MCP parity

Every tool above mirrors a core `audit-core` CLI subcommand one-to-one: MCP
names are snake-cased (`scan_all`) and CLI names dash-cased (`scan-all`), and
both call the same orchestrator function, so a result is identical whichever
way you drive it. The two surfaces are held in lockstep by parity guard tests that
recompute both registries and fail CI if a `*_scan` MCP tool lacks its `*-scan`
CLI subcommand (or vice versa), and by the count guards that pin the
`278 MCP tools` / `277 CLI subcommands` headline numbers. See the
[CLI reference](cli-reference.md) for the subcommand twins and their flags, and
the [tool surface](tool-surface.md) for the registration tables behind the
guarantee.

Combined with phase gating and terse returns, the parity means the whole
pipeline is one deterministic tool surface an agent can sequence at a fraction of
the naive token cost: narrow to the phase you are in, read the digest, and open
the `audit://` resource only when a finding needs the full artifact.
