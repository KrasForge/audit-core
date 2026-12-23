# Artifact reference

The JSON artifacts the pipeline writes under `audit-output/pN_<phase>/`: which phase
writes each one, its filename, purpose, and load-bearing fields. This is the field-level
companion to the [architecture](architecture.md) "artifact flow" + "data model" overview
and the [phases](phases.md) playbook.

## Conventions

- Every tool writes a `.json` artifact under `audit-output/p{N}_{phase}/` (plus a rendered
  `.md` from `render.py`). Later phases read the earlier ones, so the pipeline is a data
  chain (see [architecture](architecture.md)).
- Each artifact is a typed dataclass in `src/audit_core/models.py` that inherits the shared
  `_Artefact` mixin (uniform `to_dict()` via `dataclasses.asdict`). Nested elements
  (`Actor`, `InvariantEntry`, `Finding`, …) are their own dataclasses. This reference
  covers the 139 top-level `_Artefact` classes. Open `models.py` for element schemas.
- Every field carries a default, so a producer can emit a partial artifact and a consumer
  still deserialises through the dataclass (`artifact_io.load_artifact`). `validate` checks
  each artifact against its golden template shape and verifies cross-phase id-joins resolve
  (see [tool surface](tool-surface.md)).
- Class-to-file mapping below is authoritative (from the server's artifact map).
- **Most** artifacts also get a rendered `.md` sibling, but not all: 21 have no
  renderer registered (`scope-conflicts`, `scope-signoff`, `erc-compliance`,
  `storage-layout-diff`, `value-flow-completeness`, `zk-provenance`, `monitoring`,
  `remediation-review`, and the p2/p4/p6 propose-then-commit task files among
  them). For those, read the JSON directly. The doc used to promise an `.md`
  beside every `.json`. (#2941, #2675)

---

## p0: Scoping (`p0_scoping/`)

Engagement ground truth before analysis: effective scope, upgrade/trust model, provenance
integrity, effort concentration.

### `scope.json`: `ScopeArtefact`
The in/out-of-scope surface, chains, actors, dependencies, and upgrade model.

| Field | Type | Notes |
|---|---|---|
| `engagement` | `EngagementMeta` | Client, dates, commit |
| `source` | `EngagementSource` | Bounty competition link, platform, resolved repo |
| `target` | `TargetRepo` | Repo identity/root |
| `inScope` / `outOfScope` | `list[str]` | Effective file surface |
| `chains` | `list[ChainEntry]` | Target chains |
| `actors` | `list[ScopeActor]` | Declared roles |
| `dependencies` | `list[ScopeDependency]` | External deps |
| `upgradeModel` | `str` | Proxy/immutable/etc. |
| `severityRubric` | `str` | Platform rubric in force |
| `previousAudits` / `knownIssues` | `list[…]` | Prior art, carve-outs |
| `diffScope` | `dict` | PR/diff-audit narrowing |

### `provenance.json`: `Provenance`
Commit integrity, dependency pinning, build reproducibility, deployed-bytecode match.

| Field | Type | Notes |
|---|---|---|
| `commit` / `commitVerified` / `commitVerificationStatus` | `str` / `bool` / `str` | Signed-commit check |
| `submodules` | `list[SubmoduleEntry]` | Pin status |
| `vendoredDeps` | `list[VendoredDep]` | Vendored `lib/` |
| `generatedFiles` | `list[str]` | Non-source artefacts |
| `buildReproducible` / `deployedBytecodeMatch` | `bool` | Supply-chain integrity |
| `buildStatus` | `str` | Why `buildReproducible` is false: `failed` / `not-attempted` / `compiles` / `not-verified` (#3553) |
| `degraded` / `completeness` | `bool` / `float` | Degradation stamp |

### `target-profile.json`: `TargetProfile`
Protocol type, attacker objectives, and where effort concentrates.

| Field | Type | Notes |
|---|---|---|
| `protocolType` | `str` | Lending/AMM/bridge/… |
| `priorityObjectives` | `list[str]` | Attacker goals |
| `selection` | `SelectionCriteria` | In/out-of-scope rationale |
| `competitiveEdge` | `list[str]` | Where to dig |

### `effort-estimate.json`: `EffortEstimate`
nSLOC-driven hour/coverage budget for a formal engagement.

| Field | Type | Notes |
|---|---|---|
| `nslocTotal` / `nslocSource` | `int` / `str` | Size basis |
| `segments` | `list[EffortSegment]` | Per-area breakdown |
| `reviewDaysTotal` / `auditorDaysTotal` / `calendarDaysNeeded` | `float` | Derived schedule |
| `auditors` / `parallelEfficiency` | `int` / `float` | Team model |
| `coverageGate` | `str` | Pass/fail vs window |
| `levers` | `list[str]` | Scope-cut options |

*(+6 more, see `models.py`: `baselineNslocPerDay`, `overheadFraction`, `windowDays`,
`windowBusinessDays`, `usableCapacityDays`, `notes`. The window/capacity trio is what
`coverageGate` is decided against.)*

### `sbom.json`: `Sbom`
Software bill of materials: lockfiles, dependency pins, compiler, matched advisories.

| Field | Type | Notes |
|---|---|---|
| `lockfiles` / `remappings` | `list[…]` | Build inputs |
| `directDependencies` / `transitiveDependencies` / `submodules` | `list[DependencyPin]` | Pinned deps |
| `compiler` / `compilerPinned` / `compilerKnownBugs` | `str` / `bool` / `list` | solc posture |
| `compilersByProject` / `projectsScanned` | `list[…]` / `list[str]` | One row per workspace member, so a monorepo's second compiler is not hidden behind the first (#3549) |
| `unpinned` | `list[UnpinnedDep]` | Floating deps |
| `advisoriesMatched` | `list[AdvisoryMatch]` | CVE/advisory hits |

### `deployment-set.json`: `DeploymentSet`
The deployed address set: chains, proxy/impl pairs, factories, enumerated children.

| Field | Type | Notes |
|---|---|---|
| `chains` | `list[DeploymentChain]` | Per-chain deployments |
| `proxyImplementationPairs` | `list[ProxyImplPair]` | Proxy linked to impl |
| `factories` / `enumeratedChildren` | `list[…]` | Factory-spawned instances |
| `unresolved` | `list[str]` | Address gaps |
| `onchainProbed` | `bool` | Live-probe flag |

### `engagement-terms.json`: `EngagementTerms`
Rules of engagement: NDA, disclosure, safe harbor, testing permissions, infra access.

| Field | Type | Notes |
|---|---|---|
| `nda` / `disclosure` / `safeHarbor` | `NdaTerms` / `DisclosureTerms` / `SafeHarborTerms` | Legal terms |
| `testing` / `infraAccess` | `TestingPermissions` / `InfraAccess` | What is authorised |
| `signedBeforeTechnicalWork` / `roeGate` | `bool` / `str` | Gate before work starts |
| `blockingGaps` | `list[str]` | Missing sign-offs |

### `intake.json`: `Intake`
Documentation-readiness intake questionnaire.

| Field | Type | Notes |
|---|---|---|
| `questionnaire` | `dict` | Intake answers |
| `documentationReadiness` | `DocumentationReadiness` | Docs-completeness score |

### `rule-equivalence.json`: `RuleEquivalence`
Toolchain pre-flight (#2078): every packaged Datalog rule pack evaluated against its golden model, and against Soufflé when `logos` has it. `status` stays `run` when `souffle` is absent, because the mandatory pure-Python arm still checked the goldens; each pack then records `comparedBackend: python-only`.

| Field | Type | Notes |
|---|---|---|
| `backend` | `str` | Which backend `solve_datalog` picks under `auto` |
| `souffleAvailable` | `bool` | False degrades the run to the golden arm alone |
| `packsChecked` / `packsAgreeing` / `packsFailing` | `int` | Roll-up |
| `packs` | `list[RulePackCheck]` | Per-pack verdict + per-output mismatch detail |
| `ruleIssues` | `list[str]` | Mistakes in the shipped rules, such as a misspelled predicate. A rule with one derives nothing and raises no error |

### `scope-conflicts.json`: `ScopeConflicts`
Where in-scope code references out-of-scope components, plus dependency reconciliation.

| Field | Type | Notes |
|---|---|---|
| `outOfScopeReferenced` | `list[ScopeConflict]` | In-scope trusts out-of-scope |
| `dependencyReconciliation` | `list[DependencyScopeReconciliation]` | Dep vs scope |
| `boundarySuggestions` | `list[ScopeConflict]` | Proposed re-scoping |

### `scope-signoff.json`: `ScopeSignoff`
The client/auditor sign-off gate on the agreed scope.

| Field | Type | Notes |
|---|---|---|
| `client` / `auditor` / `date` / `commit` | `str` | Signatories |
| `agreedInScope` | `list[str]` | Frozen surface |
| `outOfScopeAcknowledgements` | `list[OutOfScopeAck]` | Explicit carve-outs |
| `signed` | `bool` | Gate satisfied |

### `targets.json`: `TargetsArtefact`
Multi-target engagement roll-up (several repos under one engagement).

| Field | Type | Notes |
|---|---|---|
| `engagement` | `EngagementMeta` | Shared engagement meta |
| `targets` | `list[EngagementTarget]` | Per-target entries |
| `crossTarget` | `CrossTargetAnalysis` | Shared-code/cross-target risk |
| `rollup` | `TargetsRollup` | Aggregate summary |

---

## p1: Fingerprinting (`p1_fingerprinting/`)

Risk-oriented map of the system: framework, ERCs, actors, value flow, dependencies,
architecture, lineage. Read it before you read a contract top-to-bottom.

### `fingerprint.json`: `Fingerprint`
Protocol category, ERCs, compiler, upgrade model, and the fingerprint families.

| Field | Type | Notes |
|---|---|---|
| `protocol` / `category` | `str` | Identity + class |
| `chains` | `list[str]` | Target chains |
| `scope` / `compiler` | `Scope` / `Compiler` | Surface + toolchain |
| `upgradeModel` | `str` | Proxy/immutable/etc. |
| `upgradeSurface` | `str` | `detected` / `none-found` / `unknown`, the claim shape p0 uses |
| `ercsDetected` | `list[str]` | Standards in use |
| `assemblyUsed` | `bool` | Inline-assembly flag |
| `dependencies` | `list[Dependency]` | External deps |
| `metadataFingerprints` / `selectorFingerprints` / `abiFingerprints` / `structuralFingerprints` / `similarityFingerprints` | `list[…]` | Fingerprint families |
| `compositionModel` | `str` | How contracts compose |

*(+15 more, see `models.py`, incl. `complexityMetrics`, `storagePatterns`, `panicCount`/`unwrapCount` for packs, and `jev`, the typed-decision answers, absent without `TYPESAFE_API_KEY`)*

### `actors.json`: `Actors`
Privileged roles and the authorization model.

| Field | Type | Notes |
|---|---|---|
| `actors` | `list[Actor]` | Roles + capabilities |
| `trustBoundaries` | `list[str]` | Privilege seams |
| `authModel` | `str` | Ownable/AccessControl/… |
| `missingAuthFunctions` | `list[str]` | Unprotected entrypoints |

### `value-flow.json`: `ValueFlow`
Where value enters, rests, and leaves, plus token surface and MEV exposure.

| Field | Type | Notes |
|---|---|---|
| `valueCustody` | `ValueCustody` | Who holds funds |
| `feeExtractionPoints` | `list[str]` | Fee sites |
| `accountingModel` | `str` | Shares/balances model |
| `tokenSurface` | `TokenSurface` | Tokens handled |
| `mevExposure` | `MevExposure` | MEV surface |
| `roundingStrategy` | `RoundingStrategy` | Rounding direction |
| `oracleRisks` | `OracleRisks` | Price dependencies |
| `tokenCompatibilityMatrix` | `list[TokenCompatibilityEntry]` | Weird-token tolerance. Each check carries a four-state `status` (`safe` / `unsafe` / `notApplicable` / `unknown`) alongside the legacy `safe` bool, so a dimension nobody could decide is distinguishable from one that is genuinely handled (#3302) |

*(+5 more, see `models.py`)*

### `value-flow-completeness.json`: `ValueFlowCompleteness`
The negative-space pass over `value-flow.json`: what the value map does *not*
account for. No renderer, so read the JSON.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | Ran / degraded, so an empty `findings` is not read as clean |
| `nodesAnalyzed` | `int` | Value-flow nodes the pass covered |
| `findingCount` | `int` | Surviving findings |
| `findings` | `list[NegativeSpaceFinding]` | Unaccounted flows |
| `suppressed` | `list[NegativeSpaceFinding]` | Filtered, kept so a suppression is auditable |
| `notes` | `str` | Degradation reason |

### `attack-surface.json`: `AttackSurface`
Dependencies, async boundaries, lifecycle, timing deps, and coverage gaps.

| Field | Type | Notes |
|---|---|---|
| `dependencies` | `list[Dependency]` | External surface |
| `asyncBoundaries` | `list[AsyncBoundary]` | Callback/async seams |
| `lifecycle` | `list[LifecycleState]` | State surface |
| `timingDeps` / `livenessDeps` | `list[…]` | Timing/liveness assumptions |
| `errorHandling` / `encodingRisks` | `list[…]` | Failure modes |
| `attackSurface` | `list[AttackSurfaceEntry]` | Enumerated entry points |
| `testCoverage` | `CoverageAnalysis` | Coverage over surface |

*(+5 more, see `models.py`)*

### `environment.json`: `Environment`
Build/compiler/test/coverage environment established by `environment_setup`.

| Field | Type | Notes |
|---|---|---|
| `framework` / `compilerVersions` | `str` / `list[str]` | Toolchain |
| `optimizer` / `viaIR` | `Optimizer` / `bool` | Compile settings |
| `buildSuccess` / `buildWarnings` | `bool` / `list[str]` | Build result |
| `testResults` / `coverage` | `TestResults` / `Coverage` | Baseline suite |
| `chainChecks` | `ChainChecks` | On-chain sanity |

### `graph-analysis.json`: `GraphAnalysis`
Call/inheritance graphs, CFG/DFG facts, tainted flows, read-only-reentrancy sites.

| Field | Type | Notes |
|---|---|---|
| `callGraph` / `inheritanceGraph` | `CallGraphFacts` / `InheritanceGraphFacts` | Structure |
| `sequenceDiagrams` | `SequenceDiagramFacts` | Interaction traces |
| `cfgFacts` / `dfgFacts` | `list[…]` | Control/data flow |
| `taintedValueFlows` | `list[TaintedValueFlow]` | Tainted value paths |
| `readOnlyReentrancy` | `list[ReadOnlyReentrancyEntry]` | RO-reentrancy loci |
| `externalCallCycles` / `deadCodeHotspots` | `list[…]` | Cycle/dead-code hotspots |

*(+7 more, see `models.py`)*

### `visualizations.json`: `Visualizations`
Rendered call/inheritance/sequence graphs, storage maps, CFG/DFG, decompilations.

| Field | Type | Notes |
|---|---|---|
| `callGraphs` / `inheritanceGraphs` / `sequenceDiagrams` | `list[VisualizationEntry]` | Diagram assets |
| `storageMaps` | `list[StorageMapEntry]` | Storage layout maps (rendered, sequential) |
| `storageSlotMap` | `dict` | Symbolic slot map (#3352): every access as the address it writes, including assembly `sstore` and ERC-7201 bases. Carries the keccak-injectivity assumption; an irreducible slot is `unknown` |
| `cfgs` / `dfgs` / `decompilations` | `list[…]` | Flow/decomp assets |

### `erc-compliance.json`: `ErcComplianceMatrix`
Per-standard conformance checks with pass/fail/warning tallies.

| Field | Type | Notes |
|---|---|---|
| `detectedStandards` | `list[str]` | ERCs checked |
| `checks` | `list[ErcComplianceCheck]` | Per-rule results |
| `ercConformance` | `list[ErcConformance]` | Per-standard verdict |
| `passCount` / `failCount` / `warningCount` | `int` | Tallies |

### `recon.json`: `Recon`
Prior-art recon: previous audits, related exploits, spec drift, git history.

| Field | Type | Notes |
|---|---|---|
| `previousAudits` | `list[PreviousAudit]` | Past reports |
| `relatedExploits` | `list[RelatedExploit]` | Comparable incidents |
| `specDriftSources` / `specDrift` | `SpecDriftSources` / `list[SpecDriftItem]` | Docs-vs-code drift |
| `gitHistory` | `GitHistory` | Change hotspots |
| `activeBountyProgram` | `bool` | Existing bounty |

### `storage-layout-diff.json`: `StorageLayoutDiffReport`
Upgrade-safety storage-slot diff between two commits.

| Field | Type | Notes |
|---|---|---|
| `baseCommit` / `headCommit` | `str` | Compared revs |
| `contractsCompared` | `list[str]` | Scope |
| `diffs` | `list[StorageSlotDiff]` | Per-slot changes |
| `gapExhausted` / `gapUndersized` | `list[str]` | `__gap` issues |
| `newSlotCollisions` / `namespaceCollisions` | `list[str]` | Collision risks |
| `assemblySlotDrift` | `list[str]` | Assembly-computed slots that moved across the upgrade, which the declared layout cannot see (#3352) |
| `safe` | `bool` | Upgrade-safe verdict |

### `zk-provenance.json`: `ZkProvenance`
ZK circuit-to-verifying-key provenance (regenerate-and-match), plus the
circuit-to-verifier public-signal arity.

| Field | Type | Notes |
|---|---|---|
| `circuitHash` / `regeneratedVkHash` / `deployedVkHash` | `str` | Hash chain |
| `vkMatch` | `bool \| str` | VK match verdict |
| `ceremonyVerified` | `bool \| str` | Trusted-setup check |
| `circuitPublicInputs` / `verifierPublicInputs` | `int \| null` | Public-signal counts; `null` is undetermined, never 0 |
| `publicInputMatch` | `bool \| str` | Arity verdict. Independent of `vkMatch`: a verifier reading the wrong number of public signals embeds the audited key and passes the key diff clean |
| `degraded` | `bool` | Tooling-absent flag |

The arity check reads both sides from source, so it still returns a verdict on a
machine with no circom/snarkjs — the `vkMatch` half degrades there, this one
does not. It refuses rather than guesses whenever the count is not certain (a
parameterised array dimension, more than one `component main` in the tree), so
`publicInputMatch` is `false` only on a disagreement it actually measured.

---

## p2: Threat modeling (`p2_threat_modeling/`)

From the fingerprint to *how the system breaks*: trust boundaries, invariants, attack
trees, and the review lanes that drive p4. Several artifacts are conditional cross-chain /
state-machine lanes.

### `threat-model.json`: `ThreatModel`
The consolidation target: trust boundaries, risk clusters, hypotheses, attack trees,
privilege matrix, and the review queue p4 executes.

| Field | Type | Notes |
|---|---|---|
| `protocol` / `date` / `auditor` | `str` | Header |
| `trustBoundaries` | `list[TrustBoundary]` | Trust seams |
| `environmentAssumptions` | `list[EnvironmentAssumption]` | Deploy/infra assumptions |
| `riskClusters` | `list[RiskCluster]` | Prioritised risk areas |
| `topBugClasses` | `list[BugClass]` | Likely bug classes |
| `reviewQueue` | `list[ReviewQueueEntry]` | Lane plan for p4 |
| `privilegeMatrix` | `list[PrivilegeMatrixEntry]` | Role × capability |
| `hypotheses` / `attackTrees` | `list[…]` | Attacker reasoning |
| `externalStateDependencies` | `list[ExternalStateDependency]` | External-state trust |

*(+7 more, see `models.py`)*

### `attack-scenarios.json`: `AttackScenarios`
Minimal attack-tree cut sets enumerated by clingo (#2013): the concrete leaf-precondition combinations that achieve each root goal, ranked by plausibility (weakest leaf's feasibility) then size. No-ops (`status: skipped`) when clingo is absent.

| Field | Type | Notes |
|---|---|---|
| `scenarios` | `list[AttackScenario]` | One minimal cut set each (`id`, `leaves`, `plausibility`, `size`) |
| `treesAnalyzed` | `int` | Attack trees the solver saw |
| `truncated` | `list[str]` | Tree ids skipped (too many leaves) |

`AttackScenario.id` is the `SCN-###` handle downstream artifacts join on
(`mitigation-cutset.json`'s `pathCoverage[].scenarioId`).

### `mitigation-cutset.json`: `MitigationCutSet`
The remediation dual of the attack tree (#3376): the smallest set of guards that breaks every enumerated attack path, each ranked by how many paths it severs. Pure Python (exact hitting-set search, greedy past its own limit), so no optional solver is involved. `status: skipped` when there is no enumeration to reason over. Folded into `report.json` (`mitigationCutSet`) and `remediation.json` (`mitigationPriority`).

| Field | Type | Notes |
|---|---|---|
| `fixes` | `list[MitigationFix]` | The cut set, `rank` 1 first: `leaf`, `pathsSevered`, `coverage`, `soleGuardFor` |
| `pathCoverage` | `list[MitigationPathCoverage]` | Every path, its `scenarioId`, and the guards that break it |
| `method` / `optimal` | `str` / `bool` | `exact` / `greedy` / `trivial`, and whether the set is provably minimum |
| `pathProvenance` / `targetDerivedPaths` | `str` / `int` | `target-derived` / `template` / `mixed`. Minimal over a protocol-class template is not minimal over the target, so `template` forces `optimal: false` (#3464) |
| `pathsAnalyzed` / `pathsSevered` / `pathsUncuttable` | `int` | A path with no leaf precondition is uncuttable, never "covered" |

### `privilege-minimization.json`: `PrivilegeMinimization`
Least privilege over the p1 role map and the p2 privilege matrix (#3377): the capabilities a role holds that no code-enforced path requires, ranked by blast radius. A role whose every power is merely declared is reported as unverified, not as wholly excessive.

| Field | Type | Notes |
|---|---|---|
| `roles` | `list[RoleMinimization]` | Every analysed role: `evidence`, `grants`, `overBroad`, `isLeastPrivilege` |
| `excessiveGrants` | `list[ExcessiveGrant]` | Ranked excess: `role`, `capability`, `blastRadius`, `blastRank` |
| `unverifiedRoles` | `list[str]` | Declared-only roles, whose grants are UNKNOWN rather than excessive |

### `review-allocation.json`: `ReviewAllocation`
Risk-weighted review-effort allocation under a reviewer-hour budget (#3378): an exact 0/1 knapsack over the p2 review queue. Every weight ships with the reasons that produced it.

| Field | Type | Notes |
|---|---|---|
| `allocations` | `list[AllocatedLocus]` | Every locus: `risk`, `hours`, `riskDensity`, `funded`, `lane`, `drivers` |
| `laneBudget` | `list[LaneBudget]` | Funded hours, loci and risk per p4 lane |
| `deferred` | `list[str]` | Loci the budget does not reach |
| `coverageLimitation` | `str` | Set when the budget or the queue was clamped before the solve |

### `invariants.json`: `Invariants`
Concrete, checkable protocol properties, bucketed by domain.

| Field | Type | Notes |
|---|---|---|
| `accounting` | `list[InvariantEntry]` | Value-conservation properties |
| `authorization` | `list[InvariantEntry]` | Access properties |
| `lifecycle` | `list[InvariantEntry]` | State-machine properties |
| `economic` | `list[InvariantEntry]` | Incentive/economic properties |

Each `InvariantEntry` is `id` / `description` / `category` / `related`, plus `expression`
(+ `expressionLang`) when the property is machine-checkable and `confidence` / `source`
for provenance. There is no `stated`/`inferred`/`broken`/`untested` status field.
Whether a test exercises an invariant is recorded in p4's
[`untested-invariants.json`](#finding-recorder-artifacts) (#2542).

### `adversary-hypotheses.json`: `AdversaryHypotheses`
Ranked adversary-strategy hypotheses (collusion / sybil / principal-agent lenses).

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | Run status |
| `lensesEvaluated` / `topK` | `int` | Coverage/ranking |
| `hypotheses` | `list[AdversaryHypothesis]` | Candidate strategies |

### `expected-policies.json`: `ExpectedPolicies`
The *intended* policy reconstructed from NatSpec / docs / `TODO` comments into checkable
expectations (#1979): what p4's spec-conformance lane diffs the code against, and what
lets a deliberate sink (burn, donation) be recognised instead of reported. Value-affecting
policies are ordered first.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | Run status |
| `policyCount` / `valueAffectingCount` | `int` | Totals, the second is the p4-priority subset |
| `policies` | `list[ExpectedPolicy]` | `id`, `source` (`natspec`/`doc`/`comment-todo`), `locus`, `function`, `candidateFunctions` (a `doc` policy's name-overlap candidates, best first; `function` is the first), `statement`, `category`, `valueAffecting`, `checkHint` |

### `checklist.json`
Protocol-specific historical-findings checklist (produced by `checklist`, with no
dedicated top-level `_Artefact` class, see [phases](phases.md)).

### Cross-chain / state-machine conditional lanes

| File | Class | Purpose (key fields) |
|---|---|---|
| `cross-chain-code-scan.json` | `CrossChainCodeScanReport` | Message patterns, config surfaces, OApp features, `bugCandidates` |
| `message-lifecycle.json` | `MessageLifecycleReport` | `channel`, `packetFields`, `states`/`transitions`, `replayClasses`, `edgeCases`, `unreachableStates` |
| `vm-semantic-diff.json` | `VmSemanticDiffReport` | `source`/`dest` `ChainSemanticProfile`, `mismatches`, `suggestedInvariants`/`suggestedHarnesses` |
| `config-interactions.json` | `ConfigInteractionReport` | `surfaces`, `nodes`/`edges`, `resolutionTraces`, `suspiciousTransitions` |
| `oapp-integration-misuse.json` | `OAppIntegrationReport` | `surfaces`, `scenarios`, `hostileProfiles`, `assumptions` |
| `assumption-liveness.json` | `AssumptionLivenessReport` | `ledger` (`AssumptionLedgerRow`), `scenarios`, `riskSummary` |
| `message-catalog.json` | `MessageCatalog` | `edges` (`MessageEdge`: `srcContract`/`srcFunction` to `payloadShape` to `dstContract`/`dstHandler`, with `ordered`/`replayProtected`/`peerAuthenticated`/`failable`), `sendSites`, `receiveSites`, `crossInstanceSends` (#1977) |
| `cross-instance-invariants.json` | `CrossInstanceInvariants` | `invariants` (`CrossInstanceInvariant`: `family` conservation/valuation/ordering/round-trip/liveness, `expression`, `scope`, `relatedMessages`, `tested`), `instanceCount`, built from `message-catalog.json` + `deployment-set.json` (#1977) |
| `state-machine-analysis.json` | `StateMachineReport` | `machines`, `risks`, `diagrams`, enum/transition tallies |
| `scenario-harnesses.json` | `ScenarioHarnessReport` | `scenarios` (`HarnessScenario`), `validationErrors`, `summary` |
| `design-model-check.json` | `DesignModelCheck` | The design-level model-checking track, wired (#3362): the extracted transition system (`model`, `modelSources`), the generated TLA+/Quint `specs`, the temporal `properties` and their checker `results`, the keyless `reachability` verdicts and `permanentLockLeads` (#3363), plus the two hand-offs: `pocSeeds` to p6 and `verifiedInvariants` to p5. `status: skipped` with a reason when no checker is on PATH; the model and the reachability half still ship |

---

### `economic-attack-paths.json`: `EconomicAttackPaths`
Ranked, sized multi-step flash-loan/oracle/reentrancy paths with net profit.

| Field | Type | Notes |
|---|---|---|
| `paths` | `list[EconomicAttackPath]` | Each: `steps`, `grossProfitUsd`/`netProfitUsd`, `optimalSizeUsd`, `profitable`, `determined`, `severity`, `poc` |
| `pathsReachingSink` | `int` | Structural: how many paths reached a sink, whatever the profit verdict |
| `profitableCount` / `maxSeverity` | `int` / `str` | Roll-up over the DETERMINED paths only. With every sizing input a parametric default the dollar fields are suppressed rather than emitted (#3606) |
| `patternsConsidered` / `coverageLimitations` | `list[str]` | Search coverage |

> Written by a tool that runs in this phase and used to land in
> `p6_exploit_development/`. The tool moved with #3545 / #3546 and its
> output directory did not, so a run that stopped here grew a
> `p6_exploit_development/` directory holding one file. (#3548)

## p3: Automated triage (`p3_automated_triage/`)

Run the wrapped analyzers + the source-level `*_scan` detectors, fold into
`static-analysis.json`, then dedup/cross-reference/FP-classify into a review queue.

### `static-analysis.json`: `StaticAnalysis`
The fold target for every static analyzer and `*_scan` detector run.

| Field | Type | Notes |
|---|---|---|
| `runs` | `list[StaticAnalysisRun]` | Per-tool run + findings |
| `customRuleSets` | `list[str]` | Semgrep/etc. rulesets applied |
| `reentrancyLockScope` | `ReentrancyLockScope` | Lock-aware FP filtering |
| `sorobanAuthScope` | `SorobanAuthScope` | Pack-specific scope |
| `degraded` | `bool` | Some analyzer absent |

### `correlation.json`: `Correlation`
Declarative triage promotion (#1987/#2018): static-analysis findings correlated against the threat model by the `correlation` ruleset into promote / needs-review / blocked, each decision carrying the ground facts that drove it (why-provenance).

| Field | Type | Notes |
|---|---|---|
| `promoted` | `list[CorrelationEntry]` | Promoted findings + `why` provenance |
| `needsReview` | `list[CorrelationEntry]` | Queued for manual review |
| `blocked` | `list[CorrelationEntry]` | Never-promote detectors |
| `findingsAnalyzed` | `int` | Findings flattened from `static-analysis.json` |

### `taint.json`: `TaintScan`
Inter-procedural taint (#1988/#2018): source-to-sink reachability from the `taint` ruleset over data dependencies from Slither and from the source. Without Slither, or when it compiles nothing, only the source is used, and `coverageLimitation` says so.

| Field | Type | Notes |
|---|---|---|
| `flows` | `list[TaintFlowRow]` | Tainted value to sink, with the fact path |
| `ran` | `bool` | False when Slither absent / `--skip-tools` |
| `skippedReason` | `str` | Degradation reason when not run |
| `flowCount` | `int` | Number of flagged flows |

### `solql.json`: `SolqlReport`
SolQL-lite (#2067): the `solql_stdlib` predicate library run over structural facts from the shape AST, so reentrancy, missing access control and unchecked low-level transfers are declarative queries with why-provenance rather than regex proximity. `status` is `skipped` when no in-scope Solidity was enumerated, because a query over zero facts derives zero rows and that is not the same as a clean target. The rows also fold into `static-analysis.json`.

| Field | Type | Notes |
|---|---|---|
| `detectors` | `list[SolqlDetectorSummary]` | Every std-library detector, including the ones that derived nothing |
| `findings` | `list[SolqlDetection]` | One row per derived function, with `because` |
| `filesAnalyzed` / `functionsAnalyzed` / `findingCount` | `int` | Corpus size + roll-up |

### `negative-space.json`: `NegativeSpaceReport`
The missing-mechanism family (#2071): the seven `negative_space` rules derived by negation-as-failure over facts extracted from source. `status` is `skipped` on an empty corpus, since an empty fact base derives an empty model that reads exactly like a target with no missing checks. Supply `value-flow-completeness.json` for p1's policy-intent decision, or a deliberate burn is reported here as a stuck value; `coverageLimitation` records which of the two happened. The rows also fold into `static-analysis.json`.

| Field | Type | Notes |
|---|---|---|
| `kinds` | `list[NegativeSpaceKindSummary]` | Every rule, including the ones that derived nothing |
| `defects` | `list[MissingMechanism]` | One row per absent mechanism, with `because` |
| `coverageLimitation` | `str` | What this run could not decide |
| `filesAnalyzed` / `factCount` / `defectCount` | `int` | Corpus size + roll-up |

### `triage.json`: `Triage`
Deduped, FP-classified survivors as a risk-ordered manual-review queue.

| Field | Type | Notes |
|---|---|---|
| `confirmedLeads` | `list[ConfirmedLead]` | True-positive leads |
| `suspicious` | `list[SuspiciousItem]` | Needs manual check |
| `confirmedLeads[].pastLift`, `suspicious[].pastLift` | `float \| null` | How often the detector's hits were near a finding in past audits, against chance (1.0). Orders the hits of one severity. `null` without `AUDIT_CORE_HISTORY` |
| `dismissed` | `list[DismissedItem]` | FP with rationale |
| `extraReviewTargets` | `list[ExtraReviewTarget]` | Threat-model-derived additions |
| `degraded` | `bool` | Degradation flag |

### `known-exploit-matches.json`: `KnownExploitReport`
Loci matched against a known-exploit corpus.

| Field | Type | Notes |
|---|---|---|
| `matches` | `list[KnownExploitMatch]` | Matched patterns |
| `patternsChecked` / `highConfidenceCount` | `int` | Coverage/confidence |

*Note: `coverage-analysis.json` (`coverage_analysis`) is schemaless. It has no
backing dataclass. It shares only `zeroCoverage` and `lowBranchCoverage` with the
nested `CoverageAnalysis` element type (which `AttackSurface.testCoverage` does carry),
and adds `happyPathOnly`, `zeroCoverageFunctions`, `reviewTargets`, `mutationScore`,
`gasSnapshot`, `contractsScanned`, `summary`, `tool` and `notes` of its own.
`tests/test_init.py::_NO_MODEL` records it as "schemaless P3 cov". The claim that it
"uses the `CoverageAnalysis` element type" sent a reader to the wrong five fields.
(#2818)*

---

## p4: Manual review (`p4_manual_review/`)

The core auditing work: read prioritised loci, verify invariants by hand, hunt
business-logic/composition bugs, record findings with evidence.

### `findings.json`: `ManualFindings`
The finding ledger produced across the manual review lanes.

| Field | Type | Notes |
|---|---|---|
| `findings` | `list[Finding]` | Recorded findings (evidence, `file:line`) |
| `notes` | `str` | Lane coverage narrative |

### `review-prep.json`: `ReviewPrep`
Pre-computed review scaffolding: transfer sites, auth surface, CVEs, upgrade/gas checks.

| Field | Type | Notes |
|---|---|---|
| `transferSites` | `list[TransferSite]` | Value-moving loci |
| `authSurface` | `list[AuthEntry]` | Access-check surface |
| `cveScan` | `list[CveFinding]` | Dependency CVEs |
| `upgradeChecks` / `gasPatterns` | `list[…]` | Upgrade-safety / gas |
| `synthesisLeads` | `list[dict]` | Cross-signal leads |

### `review-workspace.json`: `ReviewWorkspace`
Accounting equations, cross-contract accounting, MEV surface, fuzz scaffolds.

| Field | Type | Notes |
|---|---|---|
| `accountingEquations` | `list[AccountingEquation]` | Value-math to verify |
| `diffTargets` | `list[DiffTarget]` | Fork-diff loci |
| `mevSurfaces` | `list[MevSurface]` | Ordering risk |
| `coverageGaps` | `CoverageGapAgg` | Untested areas |
| `fuzzScaffolds` | `list[FuzzScaffold]` | Handoff to p5 |
| `attackChecklist` | `list[AttackChecklistItem]` | Per-locus checks |
| `crossContractAccounting` | `CrossContractAccountingReport` | Embedded cross-contract flow analysis (below) |

### `CrossContractAccountingReport` (embedded)
Cross-contract value-flow analysis, carried in `ReviewWorkspace.crossContractAccounting`
rather than as a standalone file.

| Field | Type | Notes |
|---|---|---|
| `flows` | `list[CrossContractAccountingFlow]` | Inter-contract value flows |
| `invariantLinks` | `list[CrossContractInvariantLink]` | Flow-to-invariant links |
| `callbackHazards` | `list[CallbackAccountingHazard]` | Callback accounting risk |
| `feePropagationRisks` / `roundingPropagationRisks` / `crossChainMessageRisks` | `list[str]` | Propagation hazards |
| `suspiciousFlows` | `int` | Flagged count |

### `surface-sweep.json`: `SurfaceSweep`
The review-completeness map: every downstream consequence of each attacker-controlled
or privileged entrypoint, so a single flagship finding does not leave the rest of an
entrypoint's reachable effects unreviewed.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | `run`, or the degraded state when no entrypoints could be parsed |
| `entrypointCount` | `int` | External/public entrypoints swept |
| `multiConsequenceCount` | `int` | Entrypoints with >1 distinct consequence. Review all of them |
| `entrypoints` | `list[EntrypointSweep]` | Per-entrypoint `consequences`, `attackerControlled`/`privileged` flags, `file:line` |
| `notes` | `str` | Sweep narrative / coverage caveats |

### Lane-review artifacts

| File | Class | Purpose (key fields) |
|---|---|---|
| `business-logic-review.json` | `BusinessLogicReview` | `items` (`SpecConformanceItem`), invariant/drift/flow counts |
| `lifecycle-review.json` | `LifecycleReview` | `items` (`LifecycleReviewItem`), `stateCount` |
| `async-composition.json` | `AsyncCompositionReview` | `items` (`AsyncReviewItem`), `boundaryCount` |

### Finding-recorder artifacts

| File | Class | Purpose |
|---|---|---|
| `suspicious-sites.json` | `SuspiciousSites` | `sites` (`SuspiciousSite`), not-yet-confirmed loci to revisit |
| `exploit-candidates.json` | `ReviewExploitCandidates` | `candidates` (`ReviewExploitCandidate`), promoted for p6 PoC work |
| `untested-invariants.json` | `UntestedInvariants` | `invariants` (`UntestedInvariant`), handed to p5 dynamic testing |
| `lane-shard-merge.json` | `LaneShardMerge` | what the single-writer merge folded back in from the per-lane shards, plus any shard it could **not** read |

> The four recorders above write the shared artefact directly when the lanes run
> on one host (`artifact_lock` serialises them, #3300). When the lanes run in
> separate containers that lock does nothing, so each lane records into
> `lane-shards/<lane>.<writer>.json` and `merge-lane-shards` folds them in once,
> allocating every id there (#3330).

---

## p5: Dynamic analysis (`p5_dynamic_analysis/`)

Make the invariants executable: author harnesses that compile and run, drive the
fuzzers/provers, triage counterexamples into findings.

### `test-results.json`: `DynamicAnalysisResults`
Suite-run outcomes, invariant violations, proven properties.

| Field | Type | Notes |
|---|---|---|
| `testRuns` | `list[SuiteRun]` | Per-suite runs |
| `violations` | `list[Violation]` | Counterexamples |
| `provenProperties` | `list[ProvenProperty]` | Held invariants |
| `mutationSummary` / `gasDosSummary` / `forkSummary` | `dict \| None` | Rolled-up sub-results |
| `degraded` | `bool` | Tooling-absent flag |

### `test-prep.json`: `SuitePrep`
Existing-suite results, discovered invariants, differential scaffolds.

| Field | Type | Notes |
|---|---|---|
| `existingSuiteResults` | `ExistingSuiteResults` | Baseline run |
| `discoveredInvariants` | `list[DiscoveredInvariant]` | Candidate properties |
| `differentialScaffolds` | `list[DifferentialScaffold]` | Diff-test stubs |

### `invariant-derivation.json`: `InvariantDerivation`
Taxonomy to invariant/harness derivation (#1986): ranked candidate invariants, each with its taxonomy family, a severity weight, and the preconditions that fired (why-provenance), plus the harness skeletons to scaffold.

| Field | Type | Notes |
|---|---|---|
| `candidateInvariants` | `list[DerivedInvariant]` | Ranked, machine-checkable ones carry a compiling expression |
| `candidateHarnesses` | `list[DerivedHarness]` | Foundry invariant-fuzz / Echidna / two-instance-relay |
| `factSources` | `list[str]` | Which inputs contributed facts (source / fingerprint / value-flow) |

### `invariants-consolidated.json`: `ConsolidatedInvariants`
The single merge point for every invariant the earlier phases stated (#3312). The pipeline states them in four artefacts across three phases and nothing merged them, so `gen_invariants` read `p2 invariants.json` alone and ignored the two best-evidenced sources: the properties a review lane recorded by hand as untested, and the ones a passing PoC already proved violable. Entries are ranked by how the property is *known*, not by which artefact carried it.

| Field | Type | Notes |
|---|---|---|
| `invariants` | `list[ConsolidatedInvariant]` | Ranked `proven-violable` > `hand-recorded` > `source-derived` > `policy`; each carries its `sources` provenance and, when proven, the PoC `witness` |
| `coverage` | `dict` | `total` / `machineCheckable` / `descriptiveOnly` / `provenViolable` / `regressionReady` |
| `byEvidence` / `bySource` | `dict` | Tier and originating-artefact tallies |
| `excluded` | `list[dict]` | Upstream artefacts deliberately not adopted, with the reason |
| `notes` | `str` | Fires when the machine-checkable entries are a strict minority: a harness can then assert (almost) nothing, so a clean fuzz run is UNKNOWN, not clean |

### `invariant-suite.json`: `InvariantSuite`
What the consolidated invariants compiled into (#3313). Replaces `gen_invariants`, which emitted one unimplemented stub per derived property and encoded 0 of 2705 across ten engagements. A harness function is written only for an entry carrying a machine-checkable `expression`; when nothing is encodable, **no Solidity is written at all**, because a suite of unimplemented bodies reads as coverage while asserting nothing.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | `generated` / `no-encodable-properties` / `unbound-target` |
| `encoded` / `consolidatedTotal` | `int` | Properties asserted vs available |
| `files` | `list[InvariantSuiteFile]` | Per engine: foundry + echidna (fuzz), halmos (formal), regression |
| `regressionProperties` | `int` | Proven-violable entries, emitted as a fix-branch gate and expected to FAIL on the audited commit |
| `skipped` | `list[dict]` | Every entry that earned no function, with the reason |
| `dischargeGate` | `dict` | What `invariant-discharge.json` decided about the pool (#3369): a candidate z3 classified tautological or vacuous is dropped before it is encoded, a contingent one is encoded first, and every decision carries the verdict id `doctor` joins on |

### `reference-differential.json`: `ReferenceDifferential`
Reference-implementation cross-check of the target's arithmetic (#3371). The oracle is the *other* implementation, so this needs no invariant at all, which is why it reaches the nonlinear and rounding math the derivation stack structurally cannot (Karr, zone and octagon are all linear). `scaffolded` is the honest middle state: the vector harness and the Python reference stub exist and NOTHING has been compared yet.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | `run` / `scaffolded` (reference not authored: nothing compared) / `no-target` |
| `fragment` | `list[MathFragment]` | The side-effect-free numeric functions selected, ranked by how much arithmetic they do |
| `outOfFragment` | `list[dict]` | Functions deliberately not cross-checked, each with the reason a pure reference is not an oracle for it |
| `divergences` | `list[ReferenceDivergence]` | Each diverging input with both values, the rounding direction, and whether it favours the caller |
| `pocSeeds` | `list[str]` | The diverging inputs, as p6 PoC seeds |
| `vectorsCaptured` / `referenceResults` | `int` | How many observations each side produced |
| `libraries` | `list[MathLibraryCheck]` | Library functions whose name says what they compute (`sqrt`, `mulDiv`, the operations of a decimal float type), run against exact arithmetic without an authored reference. `problems` has one example per kind; `inputsRun: 0` means nothing was compared |
| `librarySkippedReason` | `str` | Why no library function was compared |

### `temporal-invariants.json`: `TemporalInvariants`
The design-vs-code gap (#3355). The model checker verifies temporal properties on the *abstract model*; this lowers the same properties onto the implementation so the p5 harness can run them, reusing the `modelcheck/properties.py` vocabulary rather than authoring a second temporal language. A property that holds in the model and fails on the code is the finding this exists to surface. Feeds `consolidate_invariants`.

| Field | Type | Notes |
|---|---|---|
| `invariants` | `list[TemporalInvariant]` | Each names its `designProperty` and carries `designStatus` (what the model said) |
| `byRoute` | `dict` | `assertion` (ground predicate, only when every identifier binds to a real accessor) / `fuzz` (handler-maintained aggregate over a bounded horizon) / `formal` / `review` |
| `machineCheckableClaimed` | `int` | CLAIMED, not verified: an expression exists. Whether it binds is `invariant_suite`'s verdict |
| `modelVerified` | `int` | How many the design-level checker actually established; `skipped` is never promoted |
| `notes` | `str` | Fires when nothing carries a ground expression, so an absence of violations from this source reads as UNKNOWN, not clean |

### `invariant-discharge.json`: `InvariantDischarge`
Static discharge of the #1986-derived invariants with z3 (#2014): abstracts each opaque call term as a fresh non-negative real and proves/refutes the decidable fragment. No-ops (`status: skipped`) when z3 is absent.

| Field | Type | Notes |
|---|---|---|
| `verdicts` | `list[InvariantVerdict]` | Per-invariant `tautology` / `contradiction` / `contingent` / `unparsed` / `assumption-entailed` / `assumption-refuted` (+ CHC `preservation`, + the `assumptions` a conditional verdict rests on) |
| `tautologies` / `contradictions` | `int` | Degenerate candidates (false-green / vacuous) caught |
| `contingent` | `int` | Genuine properties handed to the fuzz/formal lane |
| `machineCheckable` | `int` | Candidates the solver saw |
| `assumptionEntailed` / `assumptionRefuted` | `int` | Decided only once a callee guarantee replaced the opaque-call fresh real: holds under a trust assumption, not unconditionally |
| `interfaceContracts` | `int` | Callee guarantees available. Zero means the pre-#3365 opaque-call abstraction throughout |

### `interface-contracts.json`: `InterfaceContracts`
The assumption inventory as `(component, assume, guarantee)` triples, discharged where a callee is internal and surfaced as residual trust assumptions where it is not (#3364). Built from `composability-assumptions.json`, `token-compatibility.json`, `assumption-liveness.json` and `threat-model.json` without re-detecting anything.

| Field | Type | Notes |
|---|---|---|
| `contracts` | `list[dict]` | One `(component, assume, guarantee)` triple per recorded assumption, with the producer it came from in `source` |
| `discharges` | `list[dict]` | `discharged` / `violated` / `residual` per contract. `verified` is set only where a checker established the guarantee |
| `findings` | `list[dict]` | The `violated` set: an internal callee that does not establish a caller's assumption |
| `residualTrustAssumptions` | `list[dict]` | The undischargeable residue, bound for the p8 report |
| `calleeGuarantees` | `list[dict]` | The machine-readable half, consumed as the cross-call transition model by `invariant_discharge` and Houdini (#3365) |
| `internalCallees` / `externalCallees` / `unresolvedCallees` | `int` | How each callee resolved against the audited tree |

Optional auditor input: `p5_dynamic_analysis/interface-contract-overrides.json`, a `calleeGuarantees` list declaring a bound or a preserved-cell set the artifacts cannot derive (an oracle's price band). A declared guarantee is labelled `origin: declared` and never sets `verified`.

### `bridge-interface-contracts.json`: `BridgeInterfaceContracts`
The cross-chain bridge interface as an assume-guarantee pair (#3366): what the destination relies on without re-checking, against what the emitting handler validates.

| Field | Type | Notes |
|---|---|---|
| `pairs` | `list[dict]` | One row per packet field, with `covered` and the evidence that settled it |
| `findings` | `list[dict]` | Uncovered fields where the emitting handler IS in the audited tree |
| `residualTrustAssumptions` | `list[dict]` | Uncovered fields on an out-of-scope counterparty chain, plus the OApp protocol assumptions |
| `witnessScenarios` | `list[str]` | The adversary sequences handed to `two_instance_harness` |
| `sourceSideAudited` | `bool` | False when no `send`/`encode` pattern was found, i.e. every source guarantee is claimed rather than confirmed |

### `test-workspace.json`: `SuiteWorkspace`
Handler scaffolds, fuzz campaigns, adversarial mocks, triaged invariants.

| Field | Type | Notes |
|---|---|---|
| `handlerScaffolds` | `list[HandlerScaffold]` | Invariant handlers |
| `fuzzCampaigns` | `list[FuzzCampaign]` | Echidna/Medusa/Foundry |
| `adversarialMocks` | `list[AdversarialMock]` | Hostile counterparties |
| `triagedInvariants` | `list[TriagedInvariant]` | Selected properties |
| `invariantHarnesses` | `list[str]` | Emitted harness paths |

### Robustness artifacts

| File | Class | Purpose (key fields) |
|---|---|---|
| `mutation-results.json` | `MutationResults` | `mutants`/`survivors`, `killed`/`survived`, `mutationScore`, `byFile` |
| `invariant-kill-rate.json` | `InvariantKillRate` | `invariantKillRate`, `perMutant`/`perInvariant`/`perMethod`, `unkilled`, `dischargeCrossCheck`, `gate` |
| `gas-dos.json` | `GasDosResults` | `hotspots`, `scalingResults`, `gasRegression`, `blockGasLimit` |
| `fork-testing.json` | `ForkTesting` | `boundAddresses`, `scenarios` (`ForkScenario`), `rpcRequired`, harness path |
| `incentive-simulation.json` | `IncentiveSimResults` | `strategies` (`IncentiveStrategy`), `protocolType`, `templatesEvaluated`, `enumeratedBy` (which route enumerated each template, #3547) |

### Cross-instance artifacts

| File | Class | Purpose (key fields) |
|---|---|---|
| `two-instance-harness.json` | `TwoInstanceHarness` | Two protocol instances plus a controllable relayer: `srcInstance`/`dstInstance`, `relayerAdversary`, `assertedInvariants`, `scaffoldPath`/`generatedFiles`, `wiringTodos` (what a human must still connect), `skippedReason` (#1977) |

---

## p6: Exploit development (`p6_exploit_development/`)

Turn confirmed findings into compiling, running PoCs and judge economic viability:
separate "theoretically possible" from "actually worth doing."

### `validated-findings.json`: `ValidatedFindings`
Findings that survived PoC + validation (the pack bridge also feeds this file).

| Field | Type | Notes |
|---|---|---|
| `findings` | `list[ValidatedFinding]` | Proven, with PoC + economics |
| `discarded` | `list[DiscardedCandidate]` | Rejected candidates + reason |

### `exploit-prep.json`: `ExploitPrep`
Foundry-style PoC scaffolds with `// TODO` fill-ins + economics templates.

| Field | Type | Notes |
|---|---|---|
| `candidates` | `list[ExploitCandidate]` | Scaffolded PoCs. Carries `convergence` / `foundByLanes` / `needsRefutation` from the p4 lane-convergence pass, which orders promotion (#3299) |
| `privilegePreScreen` | `PrivilegePreScreen` | Trusted-admin pre-filter |
| `coverageLimitations` | `list[str]` | What was not attempted |

### `exploit-validation.json`: `ExploitValidation`
Red-team checklists, compilation results, incentive screens per PoC.

| Field | Type | Notes |
|---|---|---|
| `redTeamChecklists` | `list[RedTeamChecklist]` | Adversarial self-review |
| `compilationResults` | `list[CompilationResult]` | Does the PoC build |
| `incentiveScreens` | `list[IncentiveScreen]` | Profit screen |
| `validatedCandidates` | `list[ValidatedCandidate]` | Survivors |
| `tenderlySimulations` | `list[TenderlySimulationResult]` | Off-chain sim (never on-chain) |

### `exploit-chains.json`: `ExploitChains`
The **clustering and triage** lane: it groups co-located findings into a ranked
candidate worklist showing what joined each pair, and it **grades nothing**. The
compositional claim belongs to `optimal-exploit-chains.json`, and only an
execution-backed chain is severity-bearing (#3698).

| Field | Type | Notes |
|---|---|---|
| `chains` | `list[ExploitChain]` | Candidate groupings. Each carries `linkage` (`verified` / `assumed` / `unconstrained` / `refuted`, plus `grounded` and the `linkingAtoms` that actually joined the steps), `escalated` (always `false` in this lane) and `severityBasis` (`not-graded (clustering lane)`). `combinedSeverity` is the most severe member's grade carried over, never a chain verdict (#3607, #3490) |
| `excludedNodes` | `list[ExcludedChainNode]` | Findings held OUT of the pool, with the reason. A finding that is neither poc-verified nor states a precondition cannot occupy a step: nothing about its part in a composition could be checked (#3692) |
| `scorecard` | `dict` | Chain-quality metrics + the publication gate (#3698) |

### `optimal-exploit-chains.json`: `OptimalExploitChains`
Impact-optimal exploit chain(s) composed by the clingo ASP solver (#2011): search + optimization over capability-transforming findings, pruning low-signal concatenations. No-ops (`status: skipped`) when clingo is absent. This is the lane that makes the **compositional claim**, and it grades only over typed atoms.

| Field | Type | Notes |
|---|---|---|
| `chains` | `list[ExploitChain]` | Optimal capability-valid chains |
| `objectiveImpact` | `int` | Best total escalation weight |
| `status` | `str` | `run` / `degraded` (vacuous capability model) / `skipped` (clingo absent) |
| `findingsConsidered` | `int` | Candidate findings the solver saw |
| `capabilityModel` | `dict` | The encoding's own census, including `atomsGrounded` — a census over prose atoms and one over the target's identifiers are not comparable, and saying which is what stops `1981 atoms, 0 transitions` reading as a measurement (#3693) |
| `scorecard` | `dict` | Chain-quality metrics + the publication gate (#3698) |

#### The chain-quality scorecard (`scorecard`)
Computed on every run of both lanes and gated on. Emitted unconditionally: a
metric nobody computes cannot regress, and every one of these was already at its
failing value on the run that prompted it while the artefact read as a clean pass.

| Metric | Target |
|---|---|
| `transitionsExecuted` / `transitions` | 100% to publish (#3696) |
| `topEnablerShare` | < 20% — one finding standing as the enabler in most chains is the signature of a promiscuous token, not a pivotal bug |
| `stopwordLinkedEdges` | 0 |
| `poolPocVerified` / `poolSize` | pool-restricted (#3692) |
| `atomsGrounded` | `true` — the atoms are the target's own identifiers, not English words (#3693) |
| `requiresBrokenCoverage` | >= 90% of poc-verified findings decided their requires side (#3695) |
| `publishable` | `false` **with a reason** until every transition has been executed |

### `economic-modeling.json`: `EconomicModelingReport`
Aggregate economic model. Each field is a sub-report (none get their own file).

| Field | Type | Notes |
|---|---|---|
| `attackProfitability` | `AttackProfitabilityReport` | `results`, `tvlContext`, gas price |
| `liquidationCascade` | `LiquidationCascadeReport` | `exposedPositions`, `worstCaseBadDebtUsd` |
| `governanceAttackCost` | `GovernanceAttackCostReport` | `vectors`, `cheapestAttackCostUsd`, quorum/timelock |
| `mevExtraction` | `MevExtractionReport` | sandwich/frontrun/backrun/liquidation opps |
| `tokenEmission` | `TokenEmissionReport` | `emissionSchedule`, inflation, `ponziFlags` |
| `ercProperties` | `ErcPropertiesReport` | `harnesses`, `failedProperties` |
| `radCadSimulation` | `RadCadSimulationReport` | `runs`, `invariantViolationCount`, `criticalParameters` |
| `tokenSinkSource` | `TokenSinkSourceReport` | cadCAD/TokenSPICE runs, `insolventScenarios` |

### `profitability-ledger.json`: `ProfitabilityLedger`
Attack-cost vs attack-profit margin per trust assumption.

| Field | Type | Notes |
|---|---|---|
| `entries` | `list[LedgerEntry]` | Per-assumption cost/profit |
| `safetyFactor` | `float` | Margin threshold |
| `flaggedCount` | `int` | Net-profitable count |
| `estimatorsRun` | `list[str]` | Which estimators ran |

### Self-refutation artifacts (propose-then-commit)

The refutation lane hands the agent a task file, reads its verdicts back, and
records what the verdicts changed. No renderers, so read the JSON.

| File | Class | Purpose (key fields) |
|---|---|---|
| `refutation-tasks.json` | `RefutationTasks` | `tasks` (`RefutationTask`), `taskCount`, `schemaHint` |
| (one task) | `RefutationTask` | `conclusionId`, `kind`, `claim` (what was concluded safe/benign), `locus`, `targetFields`, `context`, `instructions` |
| `refutations-applied.json` | `RefutationApplyResult` | `verdicts`, `refuted` (conclusions that did not survive), `skipped`, `appliedCount` |

---

## p7: Severity triage (`p7_severity_triage/`)

Calibrate each confirmed finding to a defensible, consistent severity (impact ×
likelihood) using the earlier phases' economic/PoC evidence. See
[severity-model.md](severity-model.md).

### `triaged-findings.json`: `TriagedFindings`
The final calibrated finding set that feeds reporting.

| Field | Type | Notes |
|---|---|---|
| `findings` | `list[TriagedFinding]` | Final severity, impact, economics. `suggestedSeverity` preserves the 7A/7B heuristic next to the auditor's prior (#1960). `sourceId` is the original p4 finding id, not the p6 candidate id. `id` carries the `CAND-###` chain forward, so cross-phase joins use `id` (#2218) |

### `severity-prep.json`: `SeverityPrep`
Impact categorisation, confidence scoring, platform-rubric prefill.

| Field | Type | Notes |
|---|---|---|
| `findings` | `list[SeverityPrepFinding]` | Pre-calibration signals. `impactFloor` is the severity a finding is worth *at least*: from the threat model (#1964) or from a profitable p6 economic path that cites it (#2225). It suppresses the low-confidence and no-PoC caps. `platformRubric.appliedRules` is the per-rule audit trail that makes a grade explainable |

### `severity-calibration.json`: `SeverityCalibration`
Impact × likelihood, chain severity, condition annotation, payout bands.

| Field | Type | Notes |
|---|---|---|
| `findings` | `list[SeverityCalibrationFinding]` | Calibrated per-finding decisions. `chainDetection.chainRationale` names the constituents behind every chain escalation. **Removed in #2223:** `llmSeverity` / `severityReasoning`, residue from a posture-A LLM path the framework no longer has. No producer ever wrote them |

---

### `economic-optimum.json`: `EconomicOptimum`
The capital-feasible attack portfolio maximising net profit (#2012): a knapsack solved by `logos` over the profitability ledger, flash-loanable attacks exempt from the capital constraint. No-ops (`status: skipped`) when clingo is absent.

| Field | Type | Notes |
|---|---|---|
| `selectedAttacks` | `list[EconomicOptimumEntry]` | The profit-maximal portfolio |
| `totalNetProfitUsd` | `float` | Combined net profit |
| `determined` / `valueSource` | `bool` / `str` | Whether the total rests on anything measured. With every selected ledger row `confidence: low` and `default`-sourced, `status` is `undetermined` and no total is emitted (#3606) |
| `capitalUsedUsd` / `capitalBudgetUsd` | `float` | Upfront capital used vs budget |
| `attacksConsidered` | `int` | Ledger rows the solver saw |

### `exploit-frontier.json`: `ExploitFrontier`
The non-dominated exploit set over (profit, capital, detectability) -- the
trade-off surface rather than one arbitrary point on it. Ranks PoC-proven
single-step findings beside the composed chains; a chain with no ledger row
is reported UNRANKED rather than priced at zero, because a free attack
dominates every real one (#3546, #2095).

| Field | Type | Notes |
|---|---|---|
| `frontier` | `list[dict]` | The non-dominated set, each row carrying the basis for its detectability score |
| `unranked` | `list[dict]` | Exploits with no profitability row, named rather than priced |
| `notes` | `str` | Why the surface looks the way it does |

> Written by a tool that runs in this phase and used to land in
> `p6_exploit_development/`. The tool moved with #3545 / #3546 and its
> output directory did not, so a run that stopped here grew a
> `p6_exploit_development/` directory holding one file. (#3548)

## p8: Reporting (`p8_reporting/`)

Assemble the client-ready report from confirmed, severity-calibrated findings. Present,
do not invent. See [reporting](reporting.md).

### `report.json`: `Report`
The final report: executive summary, per-finding write-ups, traceability. Rendered to
`report.md` / `report.html` (redacted).

| Field | Type | Notes |
|---|---|---|
| `meta` | `ReportMeta` | Client, scope, dates. `coverageLimitations` carries the #1279 degradation notes through 8A to 8C, so a degraded run cannot render as a clean pass (#2194) |
| `executiveSummary` / `systemOverview` | `str` | Prose sections |
| `findings` | `list[ReportFinding]` | Per-finding write-ups. Carries `description` (the narrative body, #1664), `cwe`/`swc` taxonomy tags (8A.6, #1208) and `mergedFrom`, the cross-tier merge provenance naming which tiers corroborated the finding (#1305, #2197). All four are rendered in `report.md` / `report.html` (#2199). `complianceNotes` holds the platform's unmet submission requirements, machine-owned and recomputed post-merge so a filled gap stops being reported (#3616); `seededFields` names the prose 8A inherited from upstream rather than anyone authoring it, which is what lets the posture-B writeup pass reach `description` (#3623). `duplicateOf` is p7's RETAINED duplicate cluster, distinct from `mergedFrom`: both rows stay in the table and this names the primary, resolved to its report id (#3672). `requiredPrivilege` / `access` / `pocVerified` are what `immunefi_reports._required_privilege` reads in preference to its keyword heuristic — none of the three used to reach the report, so the heuristic stamped permissionless findings "An attacker must already hold owner / admin" (#3671) |
| `informationals` | `list[str]` | Items deliberately not in the numbered finding set: the p6 *discarded* candidates, each with its discard reason. An informational-severity finding keeps its `I-` id and stays in `findings`, so nothing is listed twice (#2198) |
| `informationalsOffered` | `list[str]` | Bookkeeping, rendered nowhere: every `informationals` entry the 8C rebuild has ever offered this report. `merge_report` unioned the rebuild into the auditor's list, so a deleted entry came back on every re-run and an edited one came back beside its own edit. This ledger is what tells "the auditor removed this" apart from "p6 discarded something new" (#3673) |
| `gasOptimizations` | `list[GasOptimization]` | The gas deliverable. `Gas`-tier records are routed out of `findings` here by `partition_reportable`, kept out of the severity total, and written to `gas-optimizations.json` as their own submission: Code4rena and CodeHawks award and judge the gas pot separately (#3674) |
| `submissionOrder` | `list[str]` | Platform submission sort |
| `traceability` | `list[TraceLink]` | Claim to artifact/code. `pocStatus` says WHY the PoC column reads as it does — a blank cell was ambiguous between "no PoC needed" and "the PoC is an unimplemented scaffold and was suppressed", which is how `Exploit_CAND` appeared 57 times in a report whose finding bodies carried no PoC (#3614) |
| `chainedExploits` / `tokenCompatibility` | `list[dict]` / `dict` | Cross-refs |
| `provenance` | `RunProvenance` | Degradation stamp (below) |

*(+3 more, see `models.py`)*

> **Artefact-level key with no model field.** 8.6's `merge_embargo_into_report`
> (#1207) overlays a per-finding `disclosure` block (`track`, `embargoDays`,
> `publicOn`, `safeHarbor`) onto each `report.json` finding it can match by id.
> It is deliberately *not* a `ReportFinding` field: the key's absence is the
> signal that no embargo matched that finding, which a dataclass default would
> erase. Both renderers surface it (#2199, #2202).

### `report-prep.json`: `ReportPrep`
Marshalled findings + scope into the report skeleton with assigned IDs.

| Field | Type | Notes |
|---|---|---|
| `meta` | `ReportMeta` | Report header (incl. `coverageLimitations`) |
| `findingIds` | `list[FindingIdMapping]` | Cross-phase id to report id |
| `preFilled` | `list[PreFilledFinding]` | Pre-populated write-ups (incl. `description` and `mergedFrom`) |
| `platformTemplate` | `str` | Target platform format |
| `submissionPreSort` | `list[str]` | Draft submission order, each entry carrying its 8A.5 flags (`low-confidence-review`, `low-value-pattern`, `possible-duplicate:<id>`). `build_submission_order` strips the flags for `report.json.submissionOrder`, so `report-prep.md` is where they are read (#2200) |
| `findingsBeforeMerge` / `mergeGroups` | `int` / `list[MergeGroup]` | What the cross-tier dedup was handed, and every group it collapsed (#3451) |
| `excludedRecords` | `list[ExcludedRecord]` | Every p7 record kept OUT of the numbered set, with the `recordKind` or severity verdict that closed it. Without the filter, 131 records became 131 numbered findings where 57 were real (#3613) |

### `report-validation.json`: `ReportValidation`
Completeness/hardening/compliance checks before a report ships.

| Field | Type | Notes |
|---|---|---|
| `hardeningFlags` | `list[HardeningFlag]` | 8B.1 prose-quality flags: vague root cause, unquantified impact, missing PoC, missing code link, ambiguous wording, unstated precondition. Nothing to do with secrets. Redaction is a separate pass (`finalize_report_hygiene`) |
| `completenessChecks` | `list[CompletenessCheck]` | Required-field checks |
| `packagingWarnings` | `list[PackagingWarning]` | Packaging issues |
| `platformCompliance` | `list[PlatformComplianceCheck]` | Rubric compliance |
| `disputePrep` | `list[DisputePrep]` | Dispute material |
| `styleCoverage` | `list[SectionStyle]` | 8B.6 per-section em-dash density of `report.md`, each section compared against the rest of the document. A coverage signal for the ste-plain-writing pass, deliberately not a score: the pass was attested and never measured, and one section once held all 200 of a report's em dashes while every other held zero (#3623) |

### `coverage.json`: `CoverageDashboard`
Per-contract coverage matrix over static/manual/fuzz/invariant/mutation/monitor tiers.

| Field | Type | Notes |
|---|---|---|
| `contracts` | `list[ContractCoverage]` | Per-contract tiers |
| `tiers` / `tierTotals` | `list[str]` / `CoverageTierTotals` | Tier definitions/totals |
| `detectorsRun` | `list[str]` | Tools that ran |
| `mutationScore` | `float \| None` | Mutation coverage |
| `gaps` / `uncovered` / `zeroCoverageFunctions` | `list[…]` | Coverage holes |

### `disclosure.json`: `DisclosurePlan`
Responsible-disclosure / embargo plan and the public-release gate.

| Field | Type | Notes |
|---|---|---|
| `policy` / `reportDate` / `parties` | `str` / `str` / `list[str]` | Disclosure basics |
| `timeline` | `list[DisclosureTimelineEntry]` | Disclosure schedule |
| `embargoes` | `list[FindingEmbargo]` | Per-finding embargo |
| `maxEmbargoDays` | `int` | Embargo cap |
| `readyForPublic` / `gateRationale` | `bool` / `str` | Public-release gate |
| `safeHarbor` | `SafeHarborTerms` | Safe-harbor terms |

*(+7 more, see `models.py`)*

### `gas-optimizations.json`: *(a slice of `Report`)*
The gas deliverable, written by `report_write` whenever the audit graded any
record `Gas`. Not a model of its own: `meta` + the report's `gasOptimizations`
list + a note, sliced out of the finalised report so it inherits the redaction
pass. Code4rena and CodeHawks award the gas pot separately, judge it
separately, and want an instance table rather than an impact / PoC /
remediation write-up, so a section inside `report.md` is not submittable.
(#3674)

| Field | Type | Notes |
|---|---|---|
| `meta` | `ReportMeta` | Carried from the report |
| `gasOptimizations` | `list[GasOptimization]` | `file`, `line`, `pattern`, `estimatedSaving`, `suggestedChange`, `sourceId` |
| `notes` | `str` | Instance count + the separate-submission statement |

---

## p9: Remediation (`p9_remediation/`)

Verify that fixes on a fix-branch resolve each finding's root cause, introduce no
regressions, and are upgrade-safe. Treat the fix diff as fresh, unaudited code.

With `TYPESAFE_API_KEY` set, the p9 records also carry `jev` objects: the
typed-decision answers beside the heuristic they sit next to, each with its
`decisionId` (`fixes[].jev`, `operationalReadiness.jev`, `knowledgeCaptured.jev`,
`reviews[].jev`, `fixInducedFindings[].jev`, `statuses[].jev`,
`mitigationPriority[].jev`, the root-cause tasks and the autofix patches).
Without the key none of them is written. See
[jev-integration.md §3.9](jev-integration.md#39-phase-9-remediation).

### `remediation.json`: `Remediation`
Terminal remediation artifact: per-fix verification, deployment, readiness, sign-off.

| Field | Type | Notes |
|---|---|---|
| `fixes` | `list[FixVerification]` | Per-finding fix check. `regressionResult` and `storageLayoutSafe` are both TRI-STATE: `""` / `None` is NOT ASSESSED, because an unmeasured value is indistinguishable from a measured one and no default is right. On a run with no fix branch the layout verdict used to default to `True` while the 9B review reported `null` for the same findings, so the two artefacts contradicted each other (#3542, #3681) |
| `deployment` | `DeploymentVerification` | Deployed-fix match |
| `operationalReadiness` | `OperationalReadiness` | Ops posture |
| `review` | `RemediationReview` | Embedded fix-diff review (below) |
| `statuses` | `list[RemediationStatus]` | fixed / partial / mitigated / acknowledged / disputed |
| `residualRisks` | `list[ResidualRisk]` | Remaining risk |
| `signoff` | `RemediationSignoff` | Terminal sign-off. `blockedBy` names every condition that refused the signature: a rejected fix, an open critical/high residual risk (or one whose severity did not resolve), nothing reaching `fixed`, a breaking storage-layout change. It no longer consults `verifiedCommitRange`, which was a truthiness test on free text — writing the truthful "none, no fix branch" flipped `signed` to true (#3683, #1229) |
| `mitigationPriority` / `mitigationPriorityNotes` | `list[dict]` / `str` | 9A.6's fix order: cut-set guards gated on the target profile and joined to `findingIds`, or a severity-ordered fallback over the findings. The notes say which guards were dropped and why (#3464), and that the join is a keyword heuristic — each row carries `joinConfidence: "keyword"`, so `findingsClosed` is not read as a count of verified closures (#3685) |
| `storageLayoutDiff` | `dict` | 9A.7 — the phase's only MECHANICAL upgrade-safety check: the fix branch's storage layout against p1's baseline at the audited commit. `status` is `run` \| `skipped` \| `notApplicable`; `skipped` when there is no head distinct from the baseline, because diffing a commit against itself returned a confident false pass (#3679). It had no model field, so 9C's round-trip deleted it and the answer never reached the deliverable (#3680, #3312) |

*(+1 more, see `models.py`)*

### `remediation-review.json`: `RemediationReview`
Per-finding fix-diff adequacy review (also embedded in `Remediation.review`).

| Field | Type | Notes |
|---|---|---|
| `reviews` | `list[FixDiffReview]` | Per-fix diff classification. `storageLayoutSafe` is 9A.7's compiler verdict wherever the compiler diffed a contract the fix touches; the "upgradeable and a new declaration" regex only speaks where it did not, so a safe append no longer blocks sign-off (#3809, #3463) |
| `regressionRiskNotes` | `list[str]` | New-bug risk |
| `incompleteFixes` | `list[str]` | Symptom-only fixes |
| `degraded` | `bool` | Diff-tooling flag |

---

## p10: Monitoring (`p10_monitoring/`)

Turn the audit's knowledge into live defenses for a deployed target: monitors, IR runbook,
continuous re-audit triggers.

### `monitoring.json`: `Monitoring`
The operated monitor set, incident response, continuous audit, and bug-bounty plan.

| Field | Type | Notes |
|---|---|---|
| `monitoringPlan` | `MonitoringPlan` | Monitors + owners + thresholds |
| `incidentResponse` | `IncidentResponse` | IR runbook |
| `continuousAudit` | `ContinuousAudit` | Re-audit cadence/triggers |
| `bugBounty` | `BugBounty` | Bounty program + SLA |
| `invariantCoverage` | `InvariantCoverageMatrix` | Invariant to live-assertion map |
| `scaffolds` | `list[MonitorScaffold]` | Forta/Defender/Tenderly/CI stubs |
| `findingTraceability` | `list[TraceLink]` | Finding to monitor |
| `status` | `str` | Finalisation state |

### `monitor-patterns.json`: `MonitorPatterns`
The audit's own properties as runtime monitor patterns: each p2 invariant lowered to the
per-block check that fires when it breaks, and each demonstrated p6 exploit lowered to the
event sequence that is its on-chain signature. Written by `invariant-monitor` (10.6) and
`exploit-monitor` (10.7), which share the artifact and each preserve the other's rows.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | `run` when at least one origin produced patterns |
| `skippedReason` | `str` | Set only when no origin produced anything |
| `sources` | `list[LoweringSource]` | Per-origin outcome, so one skipped upstream cannot hide the other |
| `patterns` | `list[MonitorPattern]` | The CEP patterns, each citing the property it enforces |
| `skipped` | `list[UnloweredSource]` | Upstream records that produced no monitor, and why |
| `notes` | `str` | Roll-up |

### `compiled-monitors.json`: `CompiledMonitors`
The patterns as deployable backend configurations: a Forta detection-bot manifest, an
OpenZeppelin Defender Sentinel, or a Tenderly Web3 Action, plus a stateful-handler skeleton
for a cross-event pattern. Written by `monitor-compile` (10.8), consumed by `monitor-scaffold`,
which writes each config as a real file under `scaffolds/`.

| Field | Type | Notes |
|---|---|---|
| `status` | `str` | `run` or `skipped` |
| `backends` | `list[str]` | The backends compiled for |
| `patternsRead` / `statefulHandlers` | `int` / `int` | Input size and how many need a handler |
| `monitors` | `list[CompiledMonitorConfig]` | One config per pattern per backend |
| `unlowered` | `list[UnloweredSource]` | Patterns no backend could be given, and why |
| `deployability` | `list[BackendDeployability]` | Per backend: the credential env var, and the reason a deploy would no-op without it |
| `notes` | `str` | Roll-up |

*Note: `reaudit-delta.json` (`reaudit_delta`) classifies each change into a re-audit
decision: `changeDecisions` holds one `ChangeDecision` (`change`, `kind`, `action` in
no-op / diff-aware-audit / full-reaudit / re-scope, `reAuditPhase`, `reason`) per change.
`flows` lists the attacker-chosen values that reach state only since the baseline commit
(`newFlows`) or only before it (`removedFlows`). `invariants` lists the properties that held in
the baseline audit and fail now (`broken`), and those not tested again (`notRechecked`). Without
the input for one of them, that half holds a `skippedReason`.
It serialises from an element type, not a top-level `_Artefact`.*

---

## Shared / cross-phase analyses

Artifacts and blocks not owned by a single phase.

### `RunProvenance`
Degradation-provenance block stamped on other artefacts (e.g. `Report.provenance`). It records
which tools ran vs. were skipped, so a consumer can judge how complete a run is.

| Field | Type | Notes |
|---|---|---|
| `toolsRun` | `list[ToolRun]` | Tools that executed |
| `toolsSkipped` | `list[str]` | Absent-binary skips |
| `degraded` / `completeness` | `bool` / `float` | Run-completeness signal |
| `generatedAt` | `str` | Timestamp |

### `FindingIdentity`
Canonical, phase-spanning identity for one finding: carries every id-space a finding
travels through so a cross-phase consumer can join p4, p6, and p7 records.

| Field | Type | Notes |
|---|---|---|
| `sourcePhase` | `str` | Where the finding originated |
| `p4Id` / `candidateId` / `assignedId` | `str` | Per-phase id spaces |

### `jev-decisions.json`: `JevDecisions`
Written at the audit-output root by `audit_core.jev` whenever the typed-decision model
(Jev) answers a question, which happens only with `TYPESAFE_API_KEY` set. Every
answer a consumer uses is recorded here first, and the consuming field carries the
answer's `decisionId` under a `jev` key beside its value. `validate` reports an id
with no record as an error. Raw responses are cached under `jev-cache/` (not an
artifact). See [jev-integration.md](jev-integration.md).

| Field | Type | Notes |
|---|---|---|
| `decisions` | `list[JevDecision]` | One per answer: `id`, `phase`, `question`, `name`, `primitive` (`noul` / `choice` / `score`), `options` / `levels`, `answer`, `probability`, `probabilities`, `confidence`, `modelVersion`, `stateDigest`, `consumer` |
| `modelVersions` | `list[str]` | Every model that served an answer in the run |

---

## Agent author-then-apply loop helpers

Several phases use a propose-then-apply bridge so a connected agent drafts prose/decisions
into `*-tasks.json`, and an apply step folds the agent's answers back into the phase's
canonical artifact with an audit-trail record. Each family has a `*Task` (one unit),
`*Tasks` (the batch, with `taskCount` + `schemaHint`), and `*ApplyResult` (`applied` /
`skipped` / `appliedCount`) class. See [phases](phases.md) and [reporting](reporting.md).

| Family | Phase | Classes | Files (tasks, then applied) |
|---|---|---|---|
| Finding proposals | p4 | `FindingProposalTask`, `FindingProposalTasks`, `FindingProposalApplyResult` | `finding-proposal-tasks.json`, then `finding-proposals-applied.json` |
| Author fields | p6 | `AuthorFieldTask`, `AuthorFieldTasks`, `AuthorFieldApplyResult` | `author-field-tasks.json`, then `author-field-proposals.json` |
| Invariant expressions | p2 | `InvariantExpressionTask`, `InvariantExpressionTasks`, `InvariantExpressionApplyResult` | `invariant-expression-tasks.json`, then `invariant-expression-apply.json` |
| Severity decisions | p7 | `SeverityDecisionTask`, `SeverityDecisionTasks`, `SeverityDecisionApplyResult` | `severity-decision-tasks.json`, then `severity-decisions-applied.json` |
| Report write-ups | p8 | `ReportWriteupTask`, `ReportWriteupTasks`, `ReportWriteupApplyResult` | `report-writeup-tasks.json`, then `report-writeups-applied.json` |
| Root-cause verdicts | p9 | `RootCauseVerdictTask`, `RootCauseVerdictTasks`, `RootCauseVerdictApplyResult` | `rootcause-verdict-tasks.json`, then `rootcause-verdicts.json` |

---

See [phases](phases.md) for the per-phase tool playbook, [architecture](architecture.md)
for the artifact-flow / data-model overview, [reporting](reporting.md) for how findings
become the report, and [tool surface](tool-surface.md) for the CLI/MCP surface and
`validate`.
