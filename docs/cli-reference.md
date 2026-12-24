# CLI reference

The complete `audit-core` command surface: 277 subcommands (277 core), plus
those of `audit-packs` when it is installed. This is the exhaustive lookup companion to the
[tool surface](tool-surface.md) overview; for what each phase *does* see
[phases](phases.md), for the source-level detectors see [detectors](detectors.md),
and for the non-EVM packs see [ecosystem packs](ecosystem-packs.md).

## Invoking

`audit-core` is a single `argparse` parser (`cli.py::build_parser`) exposed as the
`audit-core` console script (equivalently `python -m audit_core.cli`). The server
and CLI both need `src/` importable. An editable install (`pip install -e .`)
puts the script on `PATH`, or run from the repo with `PYTHONPATH=src`:

```bash
# installed
audit-core <command> ./target [--output-dir DIR] [--skip-tools] [flags…]

# from a checkout, no install
PYTHONPATH=src python3 -m audit_core.cli <command> ./target [flags…]
```

Almost every command takes a positional target (`<repo>` for EVM commands,
`<program>`/`<contract>`/`<package>` for packs) and writes typed JSON (+ an
optional rendered `.md`) under the output directory. A handful of lifecycle
commands (`init`, `doctor`, `tools`, `validate`, `sarif`, `manifest`,
`detector-benchmark`) take an output directory instead of a target.

Most commands carry a short alias (`vf` = `value-flow-scan`, `tb` =
`trust-boundaries`). Aliases point at the same subparser, so they do not inflate
the count; both forms work identically.

## Global conventions

### Common flags

| Flag | Scope | Effect |
|---|---|---|
| `--output-dir DIR` | almost all | Where artifacts land (default `<target>/audit-output`) |
| `--skip-tools` | tool-wrapping commands | Skip external-binary invocations; still emit the artifact with a `skippedReason` |
| `--markdown` / `--md` | pre-command (global) or per-command | Also write a human-readable `.md` beside each JSON artifact |
| `--config PATH` | pre-command (global) | Load `.audit-core.toml` defaults (default: `./.audit-core.toml` if present) |
| `--scope`, `--fingerprint`, `--threat-model`, `--actors`, `--value-flow`, `--attack-surface`, `--triage`, `--validated-findings`, … | producers | Input-override flags: point a command at a specific upstream artifact instead of its phase-default path |
| `--input PATH` | cross-chain / analysis commands | Supply all inputs from one JSON file (overrides individual args) |
| `--format {json-only,both}` / `--skip-markdown` | cross-chain / analysis commands | Control JSON-only vs JSON+Markdown output |
| `--strict` | cross-chain / analysis commands | Exit non-zero on validation errors (for CI gating) |
| `--rpc` / `--rpc-url` | on-chain-aware commands | RPC endpoint for optional `cast` probing; offline if omitted |

`--skip-tools` is the load-bearing one: graceful degradation is the contract.
A command whose external binary is absent no-ops with a `skippedReason` rather
than failing, so a run on a bare container still produces every artifact. A
skipped tool is normal, not an error. Surface it and keep going.

### Where output lands

Artifacts are written under `<target>/audit-output/p{N}_{phase}/` as `.json`
(+ rendered `.md`), one directory per phase (`p0_scoping/`, `p1_fingerprinting/`,
… `p10_monitoring/`). Pack artifacts land under a `<pack>/` subdirectory. Later
phases consume earlier artifacts, so read the artifact after each command before
deciding the next step. See [artifacts under `audit-output/`](phases.md) for the
per-phase producer/consumer chain.

### CLI and MCP parity

Every core subcommand mirrors an MCP tool of the same name (dash-cased CLI maps to
snake-cased MCP): `scope-recon` maps to `mcp__audit-core__scope_recon`, `scan-all`
maps to `scan_all`, `value-flow-scan` maps to `value_flow_scan`. The two front-ends are
parallel skins over the same phase modules. A result is identical whichever way
you drive it. Two guard tests
(`tests/test_cli_mcp_scan_parity.py`, `tests/test_readme_counts.py`) recompute
both surfaces from the live registries and fail CI if they drift. The MCP surface
is 278 tools; the extra CLI subcommands are the ecosystem-pack commands, which
are CLI-only (their sole MCP entry point is `pack_bridge`). See the
[tool surface](tool-surface.md) for the full parity story.

Names below are given as the descriptive form with the short alias in the
`Aliases` column; the descriptive form is what the mirroring MCP tool is named.

---

## p0: Scoping (`p0_scoping/`)

Establish engagement ground truth: effective scope, upgrade/trust model,
provenance integrity, staffing. See [phases › p0](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `engagement-source` | `es` | Record the bounty competition link + resolved GitHub repo, writes `scope.json` (`source` block); auto-detects the platform (`--competition-url`, `--repo-url`) |
| `scope-recon` | `s0` | Auto-populate `scope.json` from the repo (framework, contracts, deps, upgrade model). Supports diff-aware scoping (`--since`/`--until`/`--with-dependents`) |
| `provenance-check` | `pc` | Verify commit integrity, submodule pinning, build reproducibility, deployed-bytecode match, writes `provenance.json` |
| `target-profile` | `tpr` | Detect protocol type, map attacker objectives, in/out-of-scope selection, writes `target-profile.json` (`--protocol-type` override) |
| `effort-estimate` | `ee` | nSLOC × complexity staffing model, writes `effort-estimate.json` (`--auditors`, `--overhead`) |
| `deployment-set` | `dset` | Enumerate proxies/factories/instances, writes `deployment-set.json` (`--rpc` for on-chain probing) |
| `sbom` | `sb` | Lockfile / remapping ingestion, writes `sbom.json` |
| `engagement-terms` | `roe` | Rules-of-engagement capture + RoE gate, writes `engagement-terms.json` |
| `intake` | `ik` | Kickoff questionnaire + readiness gate, writes `intake.json` (blocks on unsigned terms) |
| `rule-equivalence` | `rule-check` | Check the packaged Datalog rule packs against their golden models, and against Soufflé when `logos` has it, writes `rule-equivalence.json`. A toolchain pre-flight: takes no upstream artifact |
| `scope-conflicts` | `scc` | Semi-automated scope reconciliation, writes `scope-conflicts.json` |
| `scope-signoff` | `sso` | Client scope sign-off record, writes `scope-signoff.json` |
| `targets` | `multi-target` | Fold per-target scopes into a roll-up, writes `targets.json` (repeat `--scope` per target). CLI-only, no MCP twin |

---

## p1: Fingerprinting (`p1_fingerprinting/`)

Build the risk-oriented map (framework, ERCs, actors, value flow, dependencies,
architecture, lineage) plus the signature-level `skeleton`. See
[phases › p1](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `environment-setup` | `env` | Build, test, coverage bootstrap, writes `environment.json` (`--skip-tests`, `--skip-coverage`) |
| `skeleton` | none | Signature-level source skeleton, function bodies elided, writes `skeleton.md` (+ `.json`). Read this before the source |
| `surface-scan` | `ss` | Line counts, ERCs, protocol category, writes `fingerprint.json` |
| `control-plane-scan` | `cp` | Actors, access control, writes `actors.json` |
| `value-flow-scan` | `vf` | Value custody, fees, MEV surface, writes `value-flow.json` |
| `dependency-scan` | `ds` | External deps, bug families, writes `fingerprint.json` |
| `test-scan` | `ts` | Test coverage, adversarial-test presence, writes `fingerprint.json` |
| `metadata-fingerprint` | `mf` | CBOR metadata, Sourcify, artifacts, writes `fingerprint.json` |
| `selector-fingerprint` | `sf` | Selectors, interfaces, writes `fingerprint.json` |
| `abi-fingerprint` | `af` | ABI recovery, mutability, proxy, writes `fingerprint.json` |
| `structural-fingerprint` | `rf` | CFG, storage, delegatecalls, classification, writes `fingerprint.json` |
| `similarity-fingerprint` | `cf` | Similarity & clone detection, writes `fingerprint.json` |
| `fingerprinting-questions` | `fq` | The 20 fingerprinting questions, writes `attack-surface.json` |
| `forge-coverage` | `fc` | Forge coverage analysis, writes `attack-surface.json` |
| `value-flow-completeness` | `vfc` | Negative-space value flow: sinks with no drain, locks never cleared, writes `value-flow-completeness.json` |
| `hardhat-coverage` | `hc` | Hardhat coverage analysis, writes `attack-surface.json` |
| `doc-recon` | `recon` | Documentation & ecosystem recon, writes `recon.json` |
| `source-level-arch-viz` | `slv`, `source-level-viz` | Source-level architecture visualization, writes `visualizations.json` |
| `storage-layout-viz` | `stv` | Storage layout visualization, writes `visualizations.json` |
| `storage-layout-diff` | `sld` | Diff two storage layouts for upgrade safety, writes `storage-layout-diff.json` |
| `storage-slot-map` | `ssm` | Symbolic storage-slot map: every access as the address it writes (declared + assembly + ERC-7201), writes `visualizations.json` |
| `bytecode-arch-viz` | `bav` | Bytecode-side architecture visualization, writes `visualizations.json` |
| `graph-analysis` | `ga` | Parse graph artifacts, extract structural facts, writes `graph-analysis.json` |
| `erc-compliance-diff` | `ercc`, `erc-compliance` | ERC compliance matrix (4626 rounding, 2612 replay, 4337 validation, 1155 batch), writes `erc-compliance.json` |
| `read-only-reentrancy` | `ror` | Read-only reentrancy surface map, writes `read-only-reentrancy.json` |
| `composability-scan` | `composability` | Aggregate all composability detectors, writes `composability.json` |
| `return-value-assumptions` | `rva` | External-call return-value handling, writes `composability-assumptions.json` |
| `token-compatibility-matrix` | `tcm` | Per-function token weird-behaviour safety, writes `token-compatibility.json` |
| `permit2-scan` | `permit2` | Permit2 allowance / signature-transfer exposure, writes `permit2-usage.json` |
| `integration-packs-scan` | `integration-packs` | Version-specific integration hazards, writes `integration-hazards.json` |
| `zk-provenance` | `zkp` | Diff regenerated VK vs deployed verifier, writes `zk-provenance.json` |

> `fork-delta` is also a p1 producer (writes `p1_fingerprinting/fork-delta.json`);
> it is listed under [Cross-cutting](#cross-cutting--lifecycle) with the other
> diff/lifecycle tools.

---

## p2: Threat modeling (`p2_threat_modeling/`)

Reason from the fingerprint to *how the system breaks*: trust boundaries,
invariants, attack trees, review lanes. Most p2 producers fold into a shared
`threat-model.json`. See [phases › p2](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `trust-boundaries` | `tb` | Identify trust boundaries, writes `threat-model.json` |
| `attack-scenarios` | `ascn` | Enumerate minimal attack-tree cut sets via clingo, writes `attack-scenarios.json` |
| `mitigation-cutset` | `cutset` | Smallest guard set that breaks every enumerated attack path, ranked by paths severed, writes `mitigation-cutset.json` |
| `privilege-minimization` | `least-privilege` | Capabilities a role holds that no code-enforced path requires, ranked by blast radius, writes `privilege-minimization.json` |
| `review-allocation` | `ralloc` | Allocate a reviewer-hour budget across the review queue, maximising risk-weighted coverage, writes `review-allocation.json` (`--budget-hours`) |
| `boundary-analysis` | `ba` | Cross-boundary trust paths, missing validation, writes `threat-model.json` |
| `environment-audit` | `ea` | Deployment config, compiler/optimizer, infra assumptions, writes `threat-model.json` |
| `threat-tooling` | `tt` | Run threat-modeling tools (threagile/pytm/…), writes `threat-model.json` |
| `adversary-hypotheses` | `adv-hyp` | Ranked adversary-hypothesis elicitation, writes `adversary-hypotheses.json` (`--top-k`) |
| `review-planning` | `rp` | Review lanes + risk-ordered sequencing (the plan `/review` executes), writes `threat-model.json` |
| `spec-reconstruction` | `sr` | Invariants bucketed accounting/authorization/lifecycle/economic, with a machine-checkable `expression` where one exists, writes `threat-model.json` + `invariants.json` |
| `invariant-expressions-prepare` | `iep` | Prepare one authoring task per invariant that carries only prose, writes `invariant-expression-tasks.json` (no LLM call) |
| `invariant-expressions-apply` | `iea` | Apply proposed `expression`s into `invariants.json`, never clobbering one the auditor wrote |
| `threat-outputs` | `to` | Consolidate everything into the final `threat-model.json` |
| `checklist` | `cl` | Protocol-specific historical-findings checklist, writes `checklist.json` |
| `cross-chain-code-scan` | `ccs` | Cross-chain code-pattern scan, writes `cross-chain-code-scan.json` |
| `vm-diff` | `vmd`, `vm-semantic-diff` | VM semantic diff across chains, writes `vm-semantic-diff.json` (`--source-chain`/`--dest-chain`) |
| `message-lifecycle` | `mla` | Cross-chain message lifecycle analysis, writes `message-lifecycle.json` |
| `config-interaction` | `cia` | Config interaction analysis (eras, chains), writes `config-interactions.json` |
| `oapp-integration-misuse` | `oim` | OApp (LayerZero) integration-misuse analysis, writes `oapp-integration-misuse.json` |
| `assumption-liveness` | `al` | Assumption liveness analysis, writes `assumption-liveness.json` |
| `scenario-harness` | `sh` | Scenario harness generator, writes `scenario-harnesses.json` |
| `state-machine-analysis` | `sma` | State-machine extraction and risk analysis, writes `state-machine-analysis.json` |
| `design-model-check` | `dmc` | Design-level model checking: extract the TLA+/Quint transition system with an adversary, check the temporal properties with `logos`, and emit the keyless AG(EF exit) reachability verdict, writes `design-model-check.json` |
| `expected-policies` | `exp-pol` | Reconstruct the intended policy from NatSpec/docs into checkable expectations, writes `expected-policies.json` |
| `message-catalog` | `msgcat` | Typed cross-chain message edges (from srcFn to payload to dstHandler) + delivery semantics, writes `message-catalog.json` |
| `cross-instance-invariants` | `xinv` | Cross-instance invariant schemas (conservation/valuation/ordering/round-trip/liveness), writes `cross-instance-invariants.json` |

---

## p3: Automated triage (`p3_automated_triage/`)

Run the wrapped analyzers + the source-level detectors, fold everything into
`static-analysis.json`, then dedup / cross-reference / FP-classify into a
risk-ordered review queue. The **`*-scan` source-level detectors** get their own
[section below](#source-level-detectors--scan); this table is the analyzer
wrappers + triage orchestration. See [phases › p3](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `standard-static-analyzers` | `ssa` | Wrapped Slither / Aderyn / Wake / solhint / Mythril / semgrep, writes `static-analysis.json` |
| `custom-pattern-matching` | `cpm` | semgrep + custom-slither pattern matching, writes `static-analysis.json` (`--semgrep-rules-dir`, `--slither-detectors`) |
| `bytecode-evm-analysis` | `bea` | Bytecode / EVM analysis (heimdall/mythril), writes `static-analysis.json` |
| `mythril-analysis` | `myth-analysis` | Mythril symbolic execution, writes `static-analysis.json` (own pass; `--max-targets`, `--timeout-per-target`) |
| `circomspect-analysis` | `circomspect` | circomspect ZK-circuit analysis (unconstrained / under-constrained signals, non-strict `Num2Bits`, unconstrained `LessThan` / division), writes `static-analysis.json` (`--timeout`) |
| `reentrancy` | none | Dedicated reentrancy pass (classic / read-only / cross-function), writes `static-analysis.json` |
| `smtcheck` | none | solc's built-in SMTChecker (CHC/BMC) over the sources; folds per-line overflow / underflow / divByZero / out-of-bounds / reachable-assert rows into `static-analysis.json` (`--engine`, `--timeout`) |
| `scan-all` | none | Run every curated source-level `*-scan` pass in one shot, writes `static-analysis.json` |
| `viz-arch-extraction` | `vae` | Visualization & architecture extraction, writes `visualizations.json` |
| `coverage-analysis` | `cov` | Test-coverage gaps over the in-scope surface, writes `coverage-analysis.json` |
| `triage-workflow` | `tw` | Dedup, cluster, FP-classify, writes `triage.json` |
| `correlate` | none | Declarative triage promotion: findings ⋈ threat model (promote/needs-review/blocked with provenance), writes `correlation.json` |
| `known-exploits` | `kem` | Match artifacts against known historical DeFi exploits (Euler, Curve, Nomad, Wormhole, …), writes `known-exploit-matches.json` |
| `taint-scan` | none | Inter-procedural taint (source to sink) over data dependencies from the source, and from Slither when present, writes `taint.json` |
| `solql-query` | `solql` | SolQL-lite declarative detectors (reentrancy, missing access control, unchecked transfer) over the AST fact schema, each finding carrying the facts its rule fired on, writes `solql.json` and folds into `static-analysis.json` |
| `negative-space` | `missing-checks` | The missing-mechanism family (stuck value, permanent lock, dead write, uninitialized read, unguarded sink, missing staleness check, unpausable mutation) derived by negation-as-failure, writes `negative-space.json` and folds into `static-analysis.json` |
| `cross-referencing` | `xref` | Cross-reference findings vs threat model / custom rules, writes an enriched `triage.json` |
| `fp-classification` | `fpc` | False-positive classification, writes an enriched `triage.json` |
| `triage-output` | `tout` | Finalize, writes `triage.json` + summary |
| `monotonicity` | `mono` | Per-variable monotonicity over the transition relation; candidates, p4 leads and monitor seeds, writes `monotonicity.json` |

---

## p4: Manual review (`p4_manual_review/`)

The core auditing work: read the prioritised loci, verify invariants by hand,
record findings with evidence. See [phases › p4](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `review-prep` | `rwp` | Transfer sites, auth surface, dependency CVEs, upgrade-safety & gas checks, writes `review-prep.json` |
| `review-workspace` | `rws` | Accounting equations, cross-contract accounting, MEV surface, fuzz scaffolds, writes `review-workspace.json` |
| `business-logic-review` | `blr` | Business-logic / spec-conformance review lane, writes `business-logic-review.json` |
| `lane-briefing` | `lbrief` | Derive the protocol model + per-lane structural leads every review lane receives, writes `lane-briefing.json` |
| `lane-convergence` | `lconv` | Rank findings by independent-lane convergence and flag singleton highs for refutation, writes `lane-convergence.json` |
| `merge-lane-shards` | `mshards` | Fold every per-lane shard into the shared p4 artefacts as the single writer (distributed fan-out), writes `lane-shard-merge.json` (`--keep-shards`) |
| `lifecycle-review` | `lcr` | Lifecycle-state review lane, writes `lifecycle-review.json` |
| `async-composition` | `ac` | Async-composition review lane, writes `async-composition.json` |
| `add-finding` | `adf` | Record a manual finding, writes `findings.json` (`--title`/`--severity`/`--description` required) |
| `add-suspicious-site` | `ass` | Record a suspicious code site to revisit, writes `suspicious-sites.json` |
| `add-untested-invariant` | `aui` | Record an untested invariant, writes `untested-invariants.json` |
| `untested-invariant-expressions-prepare` | `uiep` | Prepare expression-authoring tasks for the invariants a review lane recorded |
| `untested-invariant-expressions-apply` | `uiea` | Apply proposed expressions onto `untested-invariants.json` |
| `promote-candidate` | `prc` | Promote a finding to exploit candidate, writes `exploit-candidates.json` (`--poc-path` binds a PoC you wrote yourself, `--bug-condition` lets `exploit-prep` search for the triggering input) |
| `finding-proposals-prepare` | `fpp` | Prepare finding-proposal tasks from the review queue, writes `finding-proposal-tasks.json` (no LLM call) |
| `finding-proposals-apply` | `fpa` | Apply agent-proposed findings into `findings.json` as `status=proposed` |
| `surface-sweep` | `ssw` | Every downstream consequence per attacker-controlled/privileged entrypoint, writes `surface-sweep.json` |

The `*-prepare` / `*-apply` pairs are the **propose-then-apply bridge**: `prepare`
marshals tasks for the agent (you) to draft, `apply` folds the drafted output
back into the artifact fill-empty-only (never clobbering confirmed data). The
same pattern recurs in p6/p7/p8/p9.

---

## p5: Dynamic analysis (`p5_dynamic_analysis/`)

Make the invariants executable: author harnesses, drive fuzzers/provers, triage
counterexamples. See [phases › p5](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `test-prep` | `tp` | Automated test prep (forge/hardhat/ape detection), writes `test-prep.json` |
| `test-workspace` | `twk` | Semi-automated testing: echidna/medusa fuzz scaffolds, writes `test-workspace.json` |
| `test-results` | `tr` | Ingest dynamic-analysis results, writes `test-results.json` (`--scan-dir` repeatable). Also runs the generated suite under Foundry's built-in invariant fuzzer (`forge test`) as the baseline property-fuzzing campaign when the target is a Foundry project; `--skip-tools` collects only pre-existing result files |
| `derive-invariants` | none | Derive ranked candidate invariants + harness skeletons from the taxonomy rules, writes `invariant-derivation.json` |
| `temporal-invariants` | `tinv` | Lower the design-level temporal properties onto the code (ground assertion / bounded-horizon aggregate / review), writes `temporal-invariants.json` |
| `consolidate-invariants` | none | Merge the invariants stated across p1/p2/p4/p6 into one evidence-ranked set, writes `invariants-consolidated.json` |
| `invariant-discharge` | `idis` | Statically discharge the derived invariants with z3, writes `invariant-discharge.json`. Reads `interface-contracts.json`, so a call with a callee guarantee is modelled by that guarantee instead of an unconstrained fresh real |
| `interface-contracts` | `ifc` | Pair every recorded assumption with the callee guarantee that would make it hold, discharge the internal ones and surface the rest as residual trust assumptions, writes `interface-contracts.json` |
| `bridge-contracts` | `brc` | Frame the cross-chain bridge interface as an assume-guarantee pair and report each destination assumption the source never guarantees, writes `bridge-interface-contracts.json` |
| `invariant-suite` | none | Compile the consolidated invariants into fuzz (foundry/echidna) + formal (halmos) harnesses, writes `invariant-suite.json` |
| `invariant-repairs-prepare` | none | For each invariant that did not compile, write the `solc` error for the agent to correct (at most 2 attempts). MCP: `prepare_invariant_repairs` |
| `invariant-repairs-apply` | none | Take the corrected expressions (`--proposals`) and compile again. MCP: `apply_invariant_repairs` |
| `concolic-seeds` | `concolic` | Solve for inputs crossing the branches the fuzzer never reached (`--coverage-history`), writes `concolic-seeds.json` |
| `halmos-check` | none | Generate + run Halmos symbolic property tests |
| `certora-prep` | none | Scaffold + run Certora CVL prover verification |
| `scribble-arm` | none | Derive Scribble annotations + run `scribble --arm` |
| `formal-verify` | none | Run the available EVM formal tools and merge one verdict (`--tools`, `--target`, `--engine`) |
| `mutation-test` | `mt` | Mutation testing (test-suite adequacy), writes `mutation-results.json` (`--max-per-file`) |
| `invariant-kill-rate` | `ikr` | How many seeded mutants the **generated invariants** kill (the derivation layer's score), writes `invariant-kill-rate.json` (`--max-mutants`, `--skip-tools`) |
| `gas-dos-test` | `gdt` | Dynamic gas & DoS testing, writes `gas-dos.json` (`--block-gas-limit`, `--gas-regression-tolerance`) |
| `fork-test` | `ft` | Mainnet-fork test harness + scenarios, writes `fork-testing.json` (`--rpc-url`, `--fork-block`) |
| `incentive-sim` | none | Incentive / agent-strategy simulation, writes `incentive-simulation.json` (`--params`) |
| `two-instance-harness` | `2ih` | Scaffold a two-instance adversarial cross-chain harness (2 instances + a controllable relayer), writes `two-instance-harness.json` |
| `reference-differential` | `refdiff` | **Reference-implementation** differential: the target's arithmetic re-implemented independently in exact Python and diffed over the same fuzzed inputs, so the oracle is the other implementation and no invariant is needed. Math libraries are checked against exact arithmetic without one to write (`--run` to execute), writes `reference-differential.json` |
| `differential-harness` | `diffh` | Weird-token **differential** harness: the same sequence against a compliant and a non-compliant ERC20, and a divergence is the finding (`--run` to execute), writes `differential-harness.json`. Replays the `scenario-seeds` sequences when they exist |
| `scenario-seeds` | `seeds` | Compile the p2 attack scenarios into ordered fuzz **seed sequences** and write the deterministic replay suite; a scenario that cannot be lowered is reported with its reason, writes `scenario-seeds.json` |
| `metamorphic` | `meta` | Metamorphic relations: split-equivalence, order-independence, replay-idempotence, accrual-order (`--relation` to narrow). **Opt-in** via `--enable`: off until each one's false-positive rate is measured across the corpus, writes `metamorphic.json` |
| `two-instance-harness` | `2ih` | Scaffold a two-instance adversarial cross-chain harness (2 instances + a controllable relayer), writes `two-instance-harness.json`. Takes `bridge-interface-contracts.json`'s mismatches as named witness scenarios |
| `differential-harness` | `diffh` | Weird-token **differential** harness: the same sequence against a compliant and a non-compliant ERC20, and a divergence is the finding (`--run` to execute), writes `differential-harness.json` |
| `metamorphic` | `meta` | Metamorphic relations (split-equivalence). **Opt-in** via `--enable`: off until its false-positive rate is measured across the corpus, writes `metamorphic.json` |

---

## p6: Exploit development (`p6_exploit_development/`)

Turn confirmed findings into compiling PoCs and judge economic viability. See
[phases › p6](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `exploit-prep` | `ep` | Foundry-style PoC scaffolds with `// TODO` fill-ins + economics templates, writes `exploit-prep.json` |
| `exploit-validation` | `ev` | Red-team checklists, compilation, incentive screens, writes `exploit-validation.json` |
| `exploit-chains` | `xc` | Compose multi-step exploit chains, writes `exploit-chains.json` (`--framework`) |
| `optimal-exploit-chains` | `oxc` | Impact-optimal exploit-chain composition via clingo ASP, writes `optimal-exploit-chains.json` |
| `chora-sweep` | | 6D: bad debt over many blocks, simulated by Chora and reproduced with Foundry, writes `chora-sweep.json` |
| `economic-modeling` | `em` | 6D: profitability, liquidation cascades, governance cost, MEV, token emission, writes `economic-modeling.json` |
| `economic-paths` | `eap` | Phase 2: search profitable multi-step economic attack paths (sized), writes `economic-attack-paths.json` |
| `profitability-ledger` | `pl` | Attack-cost vs attack-profit ledger, writes `profitability-ledger.json` (`--safety-factor`, `--rpc`) |
| `exploit-frontier` | `frontier` | Phase 7: Pareto frontier over the exploit set (profit up, capital down, detectability down), writes `exploit-frontier.json` |
| `economic-optimum` | `eo` | Phase 7: optimal attack portfolio under a capital budget via `logos`, writes `economic-optimum.json` (`--capital-usd`) |
| `validated-findings` | `vfi` | Promote candidates that survive validation, writes `validated-findings.json` |
| `author-fields-prepare` | `afp` | Prepare author-field drafting tasks, writes `author-field-tasks.json` (no LLM call) |
| `author-fields-apply` | `afa` | Apply agent-drafted author fields into `validated-findings.json` (fill-empty-only) |
| `refutations-prepare` | `refp` | Prepare self-refutation tasks: safe/benign/downgraded/discarded conclusions to falsify, writes `refutation-tasks.json` (no LLM call) |
| `refutations-apply` | `refa` | Apply refutation verdicts (which conclusions were falsified, reopening them) into the durable `refutations.json` overlay |

---

## p7: Severity triage (`p7_severity_triage/`)

Calibrate each confirmed finding to a defensible severity: impact × likelihood.
See [phases › p7](phases.md) and the [severity model](severity-model.md).

| Command | Aliases | What it does |
|---|---|---|
| `severity-prep` | `sp` | Impact categorisation, confidence scoring, rubric prefill, duplicate-likelihood, writes `severity-prep.json` |
| `severity-calibration` | `sc` | Impact × likelihood, chain-severity, payout bands, writes `severity-calibration.json` (`--params`) |
| `severity-triage` | `st` | Merge the calibrated severities, writes `triaged-findings.json` (`--params`) |
| `severity-decisions-prepare` | `sdp` | Prepare severity-decision tasks (7A/7B signals), writes `severity-decision-tasks.json` (no LLM call) |
| `severity-decisions-apply` | `sda` | Apply proposed `finalSeverity`/justification into `triaged-findings.json` (never clobbers an auditor grade) |

---

## p8: Reporting (`p8_reporting/`)

Assemble the client-ready report from calibrated findings. See
[phases › p8](phases.md) and [reporting](reporting.md).

| Command | Aliases | What it does |
|---|---|---|
| `report-prep` | `rep` | Marshal findings + scope into the report skeleton, writes `report-prep.json` |
| `report-validation` | `rv` | Check every finding has required fields/evidence, writes `report-validation.json` |
| `report-write` | `rw` | Render `report.json` + Markdown; `--html`/`--view`/`--theme` render themed `report.html` |
| `bug-reports` | `bugs` | One Immunefi-structured submission per PoC-backed finding, writes `p8_reporting/immunefi/` |
| `report-writeups-prepare` | `rwup` | Prepare report-writeup tasks (per-finding prose + summary), writes `report-writeup-tasks.json` (no LLM call) |
| `report-writeups-apply` | `rwa` | Apply drafted report prose into `report.json` (fill-blank-only) |
| `coverage-dashboard` | `covdash` | Unified coverage dashboard (contract × tier), writes `coverage.json` (`--markdown`) |
| `disclosure` | `disc` | Disclosure & embargo plan, writes `disclosure.json` (`--platform`, `--report-date`, `--vendor-ack-days`, `--fix-days`) |

Reports can carry private RPC URLs, API keys, or seed mnemonics pulled from
artifacts. The renderer applies the `audit_core.redact` guard on the Markdown
and HTML paths, but never paste secrets into chat.

---

## p9: Remediation (`p9_remediation/`)

Verify that fixes on a fix-branch resolve each finding's root cause, regress
nothing, and stay upgrade-safe. See [phases › p9](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `remediation-check` | `rc` | Diff the fix-branch vs the audited baseline, verify each root cause, check upgrade safety, detect regressions, writes `remediation.json` (`--fix-branch`, `--base-branch`) |
| `autofix-patch` | `autofix` | Mechanical remediations as unified diffs, emitted for review and NOT applied, writes `autofix-patch.json` |
| `remediation-review` | `rr` | Per-finding review of fix adequacy/completeness, writes `remediation-review.json` |
| `remediation-finalize` | `rfin` | Per-finding status, residual risk, sign-off, writes the terminal `remediation.json` (`--status-overrides`) |
| `rootcause-verdicts-prepare` | `rvp` | Prepare fix-review tasks (diff + root cause + PoC result), writes `rootcause-verdict-tasks.json` (no LLM call) |
| `rootcause-verdicts-apply` | `rcva` | Apply fix-review verdicts into the durable `rootcause-verdicts.json` overlay (never clobbers a verdict) |

---

## p10: Monitoring (`p10_monitoring/`)

Turn the audit's knowledge into live defenses for a deployed target. See
[phases › p10](phases.md).

| Command | Aliases | What it does |
|---|---|---|
| `monitoring-setup` | `ms`, `monitoring` | Derive the post-deployment monitoring plan, writes `monitoring.json` |
| `monitor-derive` | `md-mon` | Derive abstract monitors, writes `monitoring.json` |
| `invariant-monitor` | `inv-monitor` | Lower each p2 invariant to a per-block runtime monitor firing on its violation, writes `monitor-patterns.json` |
| `exploit-monitor` | `exp-monitor` | Lower each demonstrated p6 exploit to a correlated on-chain detection pattern, writes `monitor-patterns.json` |
| `monitor-compile` | `mcompile` | Compile the monitor patterns to Forta / OZ Defender / Tenderly configs, writes `compiled-monitors.json` |
| `monitor-scaffold` | `mscaf` | Emit runnable Forta / OZ Defender / Tenderly / CI scaffolds + IR runbook, writes `scaffolds/` |
| `monitor-finalize` | `mfin` | Populate ownership, IR, bounty, thresholds; IR-readiness sign-off, writes `monitoring.json` |
| `monitor-placement` | `mplace` | Monitor set covering the most value flow within a cost budget (`--budget`), writes `monitor-placement.json` |

> `reaudit-delta` (the diff-aware re-audit) is a p10-tagged tool listed under
> [Cross-cutting](#cross-cutting--lifecycle) with the other diff/lifecycle tools.

---

## Cross-cutting / lifecycle

Not tied to one phase: bootstrapping, orchestration, diff review, export, and
run hygiene. These are where a run usually starts and ends.

| Command | Aliases | What it does |
|---|---|---|
| `init` | none | Scaffold a blank `audit-output/` tree of JSON templates (`--force`) |
| `init-address` | `ia` | Bootstrap a working directory from an on-chain contract address (`--address`, `--chain-id`, `--platform`, `--engagement-type`) |
| `run` | `all` | Run the automated pipeline (phases 0 to 3) end to end (`--from`/`--to`/`--only`, `--skip-tools`, `--keep-going`). MCP: `run_pipeline` |
| `doctor` | none | Cross-artefact consistency linter: contract, id-join, dead-output, degraded-vs-clean checks across a run (exits non-zero on 🔴). Distinct from `tools` |
| `tools` | none | Report which optional external tools are installed on `PATH`, grouped by phase (`--json`). MCP: `tools_report` (this is what `/doctor` drives) |
| `validate` | `check` | Validate `audit-output` artefacts for schema / cross-phase drift. Run between phase groups |
| `config` | `cfg` | Show the resolved `.audit-core.toml` config as JSON. MCP: `load_config` |
| `manifest` | none | (Re)generate the reproducible `run-manifest.json` (`--repo` for commit/branch/submodule capture, `--json`) |
| `fork-delta` | `fd` | "The bug lives in the diff": detect the canonical upstream, diff, rank changed hunks, writes `p1_fingerprinting/fork-delta.json`. MCP: `fork_delta` |
| `review-diff` | none | PR-native diff review over changed Solidity + reverse-import closure, hunk-anchored findings (`<base>` required, `<head>` optional; `--no-dependents`, `--severity-min`, `--comments`, `--json`). MCP: `review_diff` |
| `reaudit-delta` | `rd` | Diff-aware re-audit: bucket findings vs a baseline as new/changed/still-open/newly-fixed, list new attacker flows and invariants that broke, writes `reaudit-delta.json` (`--baseline` required, `--since`/`--until`). MCP: `reaudit_delta` |
| `sarif` | none | Export findings as SARIF 2.1.0, writes `<output>/findings.sarif` (`--baseline` for new-only). MCP: `export_sarif` |
| `pack-bridge` | `pb` | Turn a non-EVM pack's `findings.json` into p4 findings and p6 candidates (`<pack>` + `--program`). MCP: `pack_bridge` |
| `detector-benchmark` | none | Precision / recall of every source-level detector over the labeled corpus, writes `detector-benchmark.json` (meta/QA; takes only `--output-dir`) |
| `bugbench` | none | Score completed runs against a corpus of REAL labelled bugs: L-class recall, per-tool attribution, false-positive budget (`<ground-truth>` + `<runs>`, `--targets`). MCP: `bugbench` |
| `pack-verify` | none | Run the PoC of a bridged pack finding and issue its receipt (`<pack>`, `--program`, `--finding`, `--poc`, `--test`, `--runner dynamic\|prove`) |
| `engagement-mode` | none | Record the engagement mode (`--mode formal\|bounty\|pr-diff`, `--base`, `--head`), which decides what `phase-status` waives |
| `attribution` | none | Trace the findings that survived p7 back to the tools that produced them (`<runs>…`), writes `attribution.json` |
| `token-usage` | none | Add up the tokens of an audit's agent sessions (`<output-dir>` + `<transcripts>…`, `--since`, `--until`, `--prices`), writes `token-usage.json` |
| `release-benchmark` | none | Recall, precision and cost per verified High/Medium of a release (`<ground-truth>` + `<runs>`, `--release`, `--surface`, `--history`, `--record`, `--check`) |
| `reviewer-cards` | none | One triage card per finding for a human reviewer's inbox, writes `reviewer-cards.json` (`--engagement`) |
| `reviewer-decisions` | none | Apply the signed decisions of that inbox to the triaged findings (`--receipts`, `--trusted-key`, `--engagement`), writes `reviewer-decisions.json` |
| `runner-doctor` | none | Check that this machine can audit offline and contains a hostile target, by doing it; exits 1 if not (`--online`, `--json`) |
| `phase-status` | none | What each phase still has open before the next may run: expected vs accounted (ran / skipped / degraded / waived) and the tools still open. MCP: `phase_status` |
| `phase-waive` | none | Record a phase's tool as N/A for this target, with a reason (`--phase`, `--tool`, `--reason`; `--tool "*"` waives everything still open). MCP: `phase_waive` |
| `record-specialist` | none | Record how one of a phase's specialist lanes was covered (`--phase`, `--specialist`, `--status dispatched\|lead\|not_applicable`, `--note`). A lane the lead did itself is a legitimate call; an unrecorded one is an unmeasured narrowing of the phase. MCP: `record_specialist` |
| `record-tool-defect` | none | Record an audit-core defect found (and fixed) while an audit ran (`--tool`, `--symptom`, `--diagnosis`, `--verdict`, `--file-changed`, `--rerun`, `--rerun-via`, `--invalidated`). Written by the `tool-debugger` agent; `validate` refuses to call the run clean until every fixed tool has been re-run. MCP: `record_tool_defect` |

---

## Source-level detectors (`*-scan`)

The 74 source-level detectors are the `*-scan` producers that fold
their findings into `p3_automated_triage/static-analysis.json`. **`scan-all` runs
63 of them** in one zero-false-positive sweep; run an individual one only for a
targeted re-run. Nine standalone passes (`code-hygiene-scan`,
`process-defect-scan`, `vyper-scan`, `pause-coverage-scan`,
`spec-conformance-scan`, `conservation-scan`, `effect-scan`, `taint-scan`,
`interval-scan`) are kept out of the curated aggregate so `scan-all` stays
zero-FP. Under MCP phase gating they split into four
`p3-scan:{core,erc,aa,crypto}` sub-groups (see [tool surface](tool-surface.md)).

Each takes `<repo>` and `--output-dir` (no other flags). See
[detectors](detectors.md) for the family-by-family list of what each finds.

The grouping below is by theme, which is not the same partition as the MCP
`p3-scan:*` phase gates. Several detectors sit in a different sub-group from the
theme they read under. For gating membership use the generated per-group lists in
the [MCP reference](mcp-reference.md#the-p3-scan-scanner-sub-groups-69), which are
reconciled against the live registry; never infer a sub-group from this section.

**Access, arithmetic & validation:**
`access-scan`, `arithmetic-scan`, `rounding-scan`, `array-length-scan`,
`validation-scan`, `identifier-scan`, `code-hygiene-scan`, `process-defect-scan`

**Reentrancy, calls & DoS:**
`lowlevel-scan`, `callback-auth-scan`, `codeless-call-scan`, `dos-scan`,
`gas-scan`, `gasparam-scan`, `emergency-scan`, `pause-coverage-scan`

**Oracle, MEV & value accounting:**
`oracle-scan`, `oracle-guard-scan`, `mev-scan`, `slippage-scan`,
`balance-scan`, `ethvalue-scan`, `accrual-scan`, `attested-settlement-scan`,
`stuck-value-scan`, `conservation-scan`, `effect-scan`

**Storage, EVM semantics & compiler:**
`storage-scan`, `storage-copy-scan`, `slot-alias-scan`, `encoding-scan`, `transient-scan`,
`blob-scan`, `selfdestruct-scan`,
`context-hazard-scan`, `pragma-scan`, `unicode-scan`, `randomness-scan`,
`vrf-scan`, `signature-scan`, `vyper-scan`

**Upgradeability & governance:**
`proxy-scan`, `checkpoint-scan`, `governance-scan`

**Spec conformance (advisory, not in `scan_all`):**
`spec-conformance-scan`

**Token / vault / permit standards:**
`erc20-scan`, `erc3009-scan`, `erc777-scan`, `token-scan`, `token-standard-scan`,
`nft-scan`, `vault-scan`, `async-vault-scan`, `permit-scan`, `xerc20-scan`

**Account abstraction & smart accounts:**
`aa-scan`, `aa-ext-scan`, `account-compat-scan`, `account-sig-scan`,
`eip7702-scan`, `modular-account-scan`, `safe-module-scan`, `tba-scan`,
`erc2771-scan`

**Cross-chain, ZK & precompiles:**
`bridge-scan`, `l2-scan`, `intent-scan`, `hook-scan`, `restaking-scan`,
`precompile-crypto-scan`, `fiat-shamir-scan`, `circom-scan` (reads `*.circom`, not Solidity)

**Inter-procedural taint:**
`taint-scan`

---

## Ecosystem-pack commands (`<pack>-*`)

The 153 non-EVM commands belong to 11 self-contained packs, each registering
`<pack>-<verb>` subcommands (CLI-only: their bridge into the shared pipeline is
the MCP `pack_bridge`). Route to a pack when the target is not Solidity; see
[ecosystem packs](ecosystem-packs.md).

| Pack | Prefix | Target |
|---|---|---|
| Solana | `solana-` | Anchor / native program or workspace |
| Cairo | `cairo-` | Starknet contract / package |
| Move | `move-` | Aptos / Sui package |
| CosmWasm | `cosmwasm-` | CosmWasm contract crate |
| ink! | `ink-` | ink! contract crate |
| Soroban | `soroban-` | Stellar Soroban contract |
| Stylus | `stylus-` | Arbitrum Stylus contract |
| Sway | `sway-` | Fuel Sway program |
| TON | `ton-` | FunC / Tact program |
| Cardano | `cardano-` | Aiken program / workspace |
| generic Rust/Wasm | `rust-wasm-` | Any Rust/Wasm contract crate |

### The common verb pattern

Every pack shares a core lifecycle; each verb takes the pack's target positional
plus `--output-dir` (and `--skip-tools` on the tool-wrapping verbs):

| Verb | What it does |
|---|---|
| `<pack>-doctor` | Which of the pack's external tools are installed (`--json`) |
| `<pack>-init` | Scaffold the pack output tree with blank templates (`--force`) |
| `<pack>-fingerprint` | Parse interface/IDL/modules, entry points, writes `fingerprint.json` |
| `<pack>-threat-model` | Pack vuln taxonomy + threat model, writes `threat-model.json` |
| `<pack>-taxonomy` | List the pack's vulnerability taxonomy (`--json`) |
| `<pack>-detect` | Run the pack's static detectors, writes `<pack>/findings.json` |
| `<pack>-build` | Compile the target with the native toolchain, writes `build.json` |
| `<pack>-exploit-gen` | Scaffold PoC stubs from `findings.json`, writes `exploit-prep.json` |
| `<pack>-run` | One-command pipeline: init, fingerprint, threat-model, detect, exploit-gen, (prove/dynamic), bridge |

### Pack-specific verbs

Beyond the common set, packs add ecosystem-native analyzers, provers, fuzzers,
dynamic runners, and ABI/spec parsers:

| Pack | Additional verbs |
|---|---|
| `solana` | `build` `cargo-audit` `dynamic` `kani` `sec3` `soteria` `trident-gen` |
| `cairo` | `amarna` `caracal` `dynamic` `prove` `snforge-gen` |
| `move` | `analyze` `fuzz` `fuzz-gen` `prove` `prover` |
| `cosmwasm` | `cargo-audit` `check` `kani` `multitest` `multitest-gen` |
| `ink` | `cargo-audit` `drink` `drink-gen` `kani` `scout` |
| `soroban` | `cargo-audit` `dynamic` `fuzz-gen` `kani` `scout` `spec` |
| `stylus` | `abi` `cargo-audit` `clippy` `dynamic` `fuzz-gen` `kani` |
| `sway` | `abi` `dynamic` `prove` |
| `ton` | `abi` `dynamic` `misti` `sandbox-gen` |
| `cardano` | `blueprint` `dynamic` `fuzz-gen` `prove` |
| `rust-wasm` | `cargo-audit` `clippy` `dynamic` `fuzz-gen` `kani` |

---

## End-to-end examples

### Automated EVM sweep (phases 0 to 3), then manual phases

```bash
# fast, offline-degrading sweep of scoping → triage
audit-core run ./target --skip-tools --keep-going

# read what the sweep produced, then drive the manual phases
audit-core validate ./target/audit-output
audit-core review-prep ./target
audit-core add-finding ./target \
  --title "Unchecked return on reward transfer" \
  --severity high --description "…" --file src/Staking.sol --line 214
audit-core severity-triage ./target
audit-core report-write ./target --html --view all --markdown
audit-core sarif ./target/audit-output          # for CI code-scanning
```

### Targeted detector re-run + PR diff review

```bash
# re-run one detector after a fix (folds into static-analysis.json)
audit-core oracle-guard-scan ./target

# review only what a PR changed, print inline-comment payloads for a bot
audit-core review-diff ./target origin/main HEAD \
  --severity-min medium --comments
```

### Non-EVM (Solana) audit through the shared pipeline

```bash
# run the pack pipeline, then bridge its findings into p6 → continue on p7/p8
audit-core solana-run ./program
audit-core pack-bridge solana --program ./program
audit-core severity-triage ./program
audit-core report-write ./program --html
```

---

See [tool surface](tool-surface.md) for the CLI/MCP architecture and phase
gating, [phases](phases.md) for the per-phase playbooks, [detectors](detectors.md)
for the source-level detector families, and [ecosystem packs](ecosystem-packs.md)
for the non-EVM packs.
</content>
</invoke>
