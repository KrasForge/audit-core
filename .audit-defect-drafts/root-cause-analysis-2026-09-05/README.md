# Audit-run framework defects: root-cause analysis

**Historical investigation snapshot.** Subsequent repairs and current validation are documented in [FIXES.md](FIXES.md). Statements below about residual behavior describe the tree before those repairs.

Investigated on 2026-09-05 against `/home/ik/audit-core`, HEAD `204d72da`, **including the existing uncommitted changes**. No framework source or engagement artifact was edited. Reproductions used temporary trees; no audit campaigns or network-dependent analyzers were rerun.

The repeated failures are mostly at boundaries: repository versus build root, scope versus dependency context, unmeasured versus measured results, source location versus finding identity, and generated scaffolds versus executed evidence. Fixing a detector in isolation does not fix its siblings or downstream consumers.

**Inventory and limits.** Found 356 records in 11 `tool-defects.json` ledgers, plus 25 Kuiper `framework-bugs/*.md` write-ups and two supplementary notes (Europeum's four deferred items and DeltaPrime's invariant-generation note). These are reports, not 383 distinct confirmed defects: entries repeat, supersede one another, and include non-defects.

| Recorded disposition | Records |
| --- | ---: |
| framework-defect, clean rerun recorded | 252 |
| framework-defect, not rerun | 11 |
| wont-fix | 59 |
| target-property | 25 |
| unreproducible | 9 |

`wont-fix` frequently means “deferred during the audit,” but also contains external-tool and operational limitations. `clean` is the historical ledger's assertion, not independent proof that the current tree or all downstream artifacts are correct. For example, Citrea [42] is explicitly superseded by [43], and the report-writeup transposition at [65] has not been independently reproduced here.

The [complete record index](ledger-index.md) preserves each recorded diagnosis, source ledger and zero-based index, listed changed files, and named regression tests. The [JSON inventory](inventory.json) additionally preserves the original records and supplementary notes. Those diagnoses are attributed to their authors; they are not silently promoted to current verified findings. [Current probes](probe-results.json) and [reproduction script](reproduce.py) distinguish the checks performed in this investigation.

## 1. Build layout is rediscovered inconsistently

**Mechanism:** many producers independently assumed `repo == Solidity project`, probing only `repo/out`, `repo/artifacts`, `repo/lib`, `repo/.gitmodules`, or `repo/foundry.toml`. Others detected a nested framework but still launched the tool with `cwd=repo`. A third variation discovered every artifact but failed to prefix its root-relative `sourceName` with the build root. These respectively cause absent inputs, wrong tool invocation, and incorrect scope filtering/deduplication.

**Recorded examples:** Citrea [0,1,4,5,23] (provenance, SBOM, fingerprints and bytecode), Bob [0,11] (source discovery and coverage), Whitechain [12,16,18] (coverage, test prep and build verification), Europeum [0,2,9] (framework/root mismatch), Arcadia [0,6,10] (rebasing, suite location and kill-rate).

**Current repair sites:** [build_roots.py:58](/home/ik/audit-core/src/audit_core/build_roots.py:58) provides shared discovery, [anchor_source_path:128](/home/ik/audit-core/src/audit_core/build_roots.py:128) restores artifact path coordinates, and [rebase_scope_to_repo:574](/home/ik/audit-core/src/audit_core/sol_scope.py:574) rebases engagement scope for per-root invocation. These fixes exist locally and their focused tests pass.

**Remaining source-confirmed instance:** [run_invariant_kill_rate:615](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/invariant_kill_rate.py:615) still requires `repo/foundry.toml`; it does not discover sibling Foundry projects. Its property list is derived only from the supplied suite manifest through [harness_properties:196](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/invariant_kill_rate.py:196). A separately authored harness needs a compatible manifest; arbitrary test files are not discovered automatically. This is a coverage limitation, now reported as unmeasured rather than zero.

**Repair direction:** carry a shared build context—engagement root, build root, compiler, source roots, output roots and resolved remappings—through each wrapper. Resolve paths once before scope filtering and aggregation.

## 2. Scope is enforced on only some intake paths

**Mechanism:** a producer filters one source of queue entries but accepts others unchanged; downstream planners trust the combined list. Merely stamping an out-of-scope warning does not prevent excluded code from consuming a finite review budget. Conversely, filtering dependencies out of the semantic context prevents resolution of imported types needed to analyze in-scope code.

**Recorded examples:** Citrea [10,24,46,48], Whitechain [13], Veno [16,18], Account Abstraction [1,3,4]. Account Abstraction's imported `DepositInfo` illustrates the distinction: the interface may be outside the review scope while still being required to understand the in-scope mapping.

**Current source evidence:** [run_review_planning:602](/home/ik/audit-core/src/audit_core/phases/p2_threat_modeling/review_planning.py:602) scope-filters the untested-path intake, but entry points are extracted separately and DoS entries are appended later. [build_allocation:345](/home/ik/audit-core/src/audit_core/phases/p2_threat_modeling/review_allocation.py:345) has no scope argument and funds its input queue. These paths still rely on upstream filtering. The shared [scope selector](/home/ik/audit-core/src/audit_core/sol_scope.py:520) and [exception parser](/home/ik/audit-core/src/audit_core/sol_scope.py:289) already solve parts of the problem elsewhere.

**Repair direction:** keep dependency/type-resolution context separate from the reportable source set; apply one authoritative scope predicate before every queue cap, allocation, and finding emission.

## 3. Several parsers recognize spelling instead of Solidity semantics

**Mechanism:** local regexes recognize a narrow syntax rather than resolved declarations, aliases, calls and effects. Missing `storage` aliases hides writes and array bounds; flat `[^()]*` patterns miss nested casts; isolated function bodies miss inherited hooks and internal helper effects. Unbounded overlapping regex alternatives caused a separate performance failure on abstract function declarations.

**Recorded examples:** Europeum deferred D-2/D-3; Account Abstraction [1,4]; Citrea [17,18,50,53,62]; Whitechain [10,11,40,41,47]; Arcadia [2,13,16]. These are related mechanisms, not one interchangeable fix.

**Current reproductions:**

- [proxy_scan.py:19](/home/ik/audit-core/src/audit_core/phases/p3_automated_triage/proxy_scan.py:19) uses `\b__gap\b`. A contract with `uint256[50] private __gap` produces no gap warning; changing only the name to `______gap` produces `missing-storage-gap`. Underscores are word characters, so the leading boundary cannot match inside the longer identifier.
- [dos_scan.py:128](/home/ik/audit-core/src/audit_core/phases/p3_automated_triage/dos_scan.py:128) tracks declared state-array names and cached lengths, without resolving `uint[] storage a = items`. A loop over `items.length` is flagged; the same loop over `a.length` is missed.
- [effect_scan._external_receivers:146](/home/ik/audit-core/src/audit_core/phases/p3_automated_triage/effect_scan.py:146) still constructs receiver candidates from state variables alone. This confirms the restricted input model; the full Europeum receiver/callee-mutability cases were not rerun.

**Repairs already present:** the nested-cast regression tests pass; [graph_analysis.py:1777](/home/ik/audit-core/src/audit_core/phases/p1_fingerprinting/graph_analysis.py:1777) replaces overlapping qualifier alternatives with an unambiguous repetition. That resolves the recorded parser hang without blaming the ASP solver.

**Repair direction:** centralize alias/type/call resolution and reuse it across detector families. Add semantic equivalence regressions: direct versus aliased state, direct versus nested casts, and direct versus inherited/helper calls.

## 4. Absence, failure and decided results share the same representation

**Mechanism:** booleans, zero counts, empty lists or nonempty run records stand in for evidence of execution. Consumers then convert “nothing was measured” into “clean,” “failed,” “Medium,” “negligible,” or “100%.” Both optimistic and pessimistic defaults fabricate a measurement.

**Recorded examples:** Account Abstraction [8,12,16,20], Arcadia [9,14], Bob [10], Citrea [26,27,59], Europeum [15,22], TCG [42] (deployment), and Kuiper's severity-calibration, scanner-health and remediation-review notes.

**Current residual:** [economic_modeling._classification_undetermined:420](/home/ik/audit-core/src/audit_core/phases/p6_exploit_development/economic_modeling.py:420) recognizes only an *empty* classification as undetermined. An unfamiliar nonempty classification is a decided zero by explicit policy. Scratch calls with `oracle-manipulation` or `reentrancy` plus unknown privilege still produce `extractableValueUsd="unknown"`, `economicSeverity="negligible"`, and `profitabilityRatio="-1.0x"`; an empty class correctly returns `undetermined`. [test_economic_modeling.py:1429](/home/ik/audit-core/tests/test_economic_modeling.py:1429) explicitly pins the unfamiliar-class behavior. This is a remaining model-policy issue, not an accidental regression in the empty-class fix. A recognized non-value DoS class is a separate case: attacker-profit severity is not finding severity.

**Current closure limitation:** [ACCOUNTED:83](/home/ik/audit-core/src/audit_core/phase_closure.py:83) excludes `errored`, and [_phase_closure:1067](/home/ik/audit-core/src/audit_core/phase_closure.py:1067) therefore reports the same open-tool list for an errored and an absent tool. The raw ledger retains the error; it is the closure/accounting view that collapses them. This follows the current closure policy and explains Europeum D-4.

**Repairs already present:** missing deployment measurements are nullable; stable scope coverage and unknown-privilege regressions pass. Passing tests do not settle the remaining taxonomy/closure policies.

**Repair direction:** preserve separate attempted/completed/decided/applicable dimensions, explicit unknown values, denominators, and per-root/per-property evidence through renderers and gates.

## 5. A source locus or display ID is used as finding identity

**Mechanism:** positional `CAND-N` IDs change on reorder; severity display IDs change on regrading; multiple real findings share file/function/classification. Joining authored fields on any of these can transplant prose, collapse distinct bugs or lose metadata. Producers and consumers also use different field names or ID namespaces.

**Recorded examples:** TCG [38] (reordered candidate writeups), Kuiper p8-01 (46 findings collapsed to 19), Kuiper p9-01 (display IDs versus candidate IDs defeat residual-risk severity lookup), DeltaPrime [16,18,20], Citrea [65].

**Current repairs verified:** [_preserve_manual_fields:702](/home/ik/audit-core/src/audit_core/phases/p6_exploit_development/manual_exploit_development.py:702) restores by unambiguous stable `sourceId` and rejects conflicting fallback IDs. [locus_fingerprint:200](/home/ik/audit-core/src/audit_core/dedup.py:200) refuses incomplete loci; mechanism-aware partitioning further separates distinct causes. Related tests pass.

**Important attribution correction:** the broad diagnosis in Citrea [65] says report-writeup application keys by source locus. The current [apply_report_writeups](/home/ik/audit-core/src/audit_core/phases/p8_reporting/report_proposals.py:242) actually indexes report `id`; [merge_report's key](/home/ik/audit-core/src/audit_core/phases/p8_reporting/manual_report_writing.py:1055) uses `findingId`/`sourceId`. Upstream locus dedup still exists in [report prep:1112](/home/ik/audit-core/src/audit_core/phases/p8_reporting/automated_report_prep.py:1112). The historical transposition may involve upstream merging or renumbered proposal inputs, but its exact current path is **not established** here. It should not be described as a reproduced locus-keyed applier bug.

**Repair direction:** use immutable finding identity across phases, separate display numbering, and verify source identity when applying previously prepared proposals. Require an explicit duplicate relation or sufficient mechanism evidence before merging.

## 6. Artifact validation does not prove freshness or causal provenance

**Mechanism:** rerun status is self-reported; invalidation is a manually authored list; validators do not traverse downstream artifact dependencies or compare producer/input fingerprints. Merge-preservation can retain old successful rows or wrong authored text after the producer is repaired. A long-lived MCP process can also keep old imported modules after source changes.

**Recorded examples:** Whitechain [14,34], Citrea [37,39,44,52,59], Veno [39], TCG [38,41].

**Current reproduction:** [tool_defects.validation_issues:491](/home/ik/audit-core/src/audit_core/tool_defects.py:491) accepts an invalidated artifact whenever `Path.exists()` is true. A scratch artifact with mtime 1 second after the Unix epoch and a ledger claiming a 2026 clean rerun returns **zero validation issues**. It checks existence, not regeneration. The reported stale downstream-artifact problem therefore remains; the existing check is even weaker than some ledger descriptions suggest.

**Partial repairs:** [_sa_merge.merge_runs:156](/home/ik/audit-core/src/audit_core/phases/p3_automated_triage/_sa_merge.py:156) now marks carried-forward rows and records producer provenance. [update_rerun:326](/home/ik/audit-core/src/audit_core/tool_defects.py:326) permits filling initially absent fix metadata. Neither establishes transitive freshness. The ledger still couples `framework-defect` to an already-applied fix, explaining duplicate/superseding records when a real issue is deferred.

**Repair direction:** give each artifact producer revision, input content hashes and run identity; compute invalidation over declared dependencies; distinguish issue diagnosis, repair status and rerun verification. Retain historical records while appending amendments.

## 7. Harness generation is counted before executability is established

**Mechanism:** invariant prose, expressions, generated functions, compiled properties, baseline passes and evaluated properties are different sets. Counting the first set as the last creates vacuous success. A first-selected abstract/base contract, statement inserted into expression position, wrong binder type, proxy address without target ABI, or fixture failure can each leave zero useful properties.

**Recorded examples:** Arcadia [6,8,10], Whitechain [17–29], DeltaPrime [6,7,11] and its invariant note, Citrea [56,57,60,62,63]. The individual recorded causes and changed files are retained in the index.

**Current source sites:** [invariant_suite.verify_build:2524](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/invariant_suite.py:2524), [certora count gate:830](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:830), and [CVL block renderer:220](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/certora_spec.py:220). The rollback decision must not be reused as a build-verification verdict; the authored-expression count must not be reused as a live-CVL-rule count. Several local fixes now carry explicit build/decision state. The full historical generation cases were not independently rerun.

**Current side-effect reproduction:** [run_halmos:672](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/halmos_harness.py:672) writes its harness *before* the `skip_tools` return at line 678. With tools skipped and dependencies mocked absent, it still creates `test/audit-core/HalmosChecks.t.sol.disabled` inside the scratch target. This matches the current docstring: skip controls binary execution, not generation. It explains the reported read-only-evidence policy conflict without claiming the flag promises a full dry run.

**Repair direction:** publish a property funnel and baseline outcome; separate generation and execution APIs; keep generated harnesses in an isolated build workspace.

## 8. External-tool wrappers use incomplete adapter contracts

**Mechanism:** the same generic repo argument is handed to tools with different project-layout, import-resolution and output formats. Output parsers then confuse no recognized findings with no findings. Failure text may be discarded and replaced with a guessed cause. CLI/MCP spelling and payload parsing are separately implemented, so parity drifts.

**Recorded examples:** Europeum [7,10,18,19] (JSON/path parity, baseline parity, Aderyn source root and c4udit parser); Citrea [2,3,21,26,27,29] (installer, source grammar, output parsing and aggregation); Arcadia [3,4,5] (transitive remappings); Whitechain [6,7,9] (tool names and chain IDs); DeltaPrime [12] (invented failure cause).

**Current remaining SMT boundary:** [_run_solc:1004](/home/ik/audit-core/src/audit_core/phases/p5_dynamic_analysis/smtchecker.py:1004) passes only `cwd` to `--allow-paths`; it does not grant the enclosing workspace containing pnpm symlink targets. It uses `subprocess.run(timeout=...)` without process-group isolation or a memory limit. These are source-confirmed mechanisms behind Europeum D-1 and Citrea [25]; no large solver process was started to reproduce their resource impact.

**Repair direction:** explicit adapters with resolved import closure, supported syntax/version, structured parse status, partial coverage and bounded process supervision. One canonical CLI/MCP command map and payload decoder should serve both interfaces.

## 9. Model proxies are reported as demonstrated facts

**Mechanism:** lane labels stand in for independent discovery; title keywords stand in for demonstrated impact; default Ethereum prices stand in for chain-native costs; generic protocol templates stand in for target-derived properties. These are model assumptions, not measurements.

**Current reproduction:** [build_convergence:556](/home/ik/audit-core/src/audit_core/phases/p4_manual_review/lane_convergence.py:556) computes independence as `len(lanes_seen) >= 2`. Two otherwise identical findings with the same `briefId` but different lane strings report `independentLanes=true`, convergence 2, and queue action `promote`. No briefing/discovery provenance is examined. This establishes the missing provenance check, not that every real multi-lane finding is dependent. It explains Citrea [43,52].

**Current economic assumption:** [resolve_live_prices:152](/home/ik/audit-core/src/audit_core/phases/p6_exploit_development/economic_modeling.py:152) requests the Ethereum coin price; [calculate_attack_profitability:611](/home/ik/audit-core/src/audit_core/phases/p6_exploit_development/economic_modeling.py:611) uses 500,000 gas for each candidate. Per-chain gas-default precedence has been repaired, but native-coin denomination and per-candidate measured gas remain distinct gaps (Whitechain [39]).

**Repair direction:** preserve the origin and uncertainty of each assumption. Independent corroboration needs discovery/brief provenance; economic outputs need explicit denomination and measured-versus-assumed inputs; generic scenarios need applicability evidence before affecting finding or remediation priority.

## 10. Multiple writers apply different preservation and hygiene rules

**Mechanism:** one writer renders/redacts/relativizes while another writes the same JSON directly. Fill-empty protection cannot distinguish generated placeholders from auditor-authored text. Renderers read stale severity fields or count records already marked duplicates. Thus a correct JSON field can disappear, be mislabeled, or leak unchanged through a sibling output path.

**Recorded examples:** Account Abstraction [23–25], DeltaPrime [8,9,18,20–22], TCG [41,43], Whitechain [44,46], and Kuiper's p7/p8 schema, summary, redaction and report-order notes.

**Current repairs visible:** [report_proposals.py:248](/home/ik/audit-core/src/audit_core/phases/p8_reporting/report_proposals.py:248) distinguishes generated summary fields and applies redaction when authored prose enters the report. Stable-key report merging is present. These are localized repairs; the whole outward-writer surface was not retested here.

**Repair direction:** enforce canonical severity, finding status, path portability and redaction at one shared outward-artifact boundary. Track field authorship explicitly rather than treating any nonempty string as an auditor decision.

## Verification and repair order

Focused existing regression run: **414 passed, 1 skipped in 17.54 seconds**. Exact command is in [verification.txt](verification.txt). The seven scratch probe groups cover gap naming, array aliases, lane provenance, economic classification, Halmos skip behavior, stale invalidated artifacts, and errored-tool accounting. Their observed results are in [probe-results.json](probe-results.json).

The highest-value repair order from this investigation is:

1. Artifact freshness and stable identity: corrupted or stale evidence can otherwise survive every subsequent repair.
2. A shared build/scope context and property-execution accounting: these control whether the intended code and properties were actually analyzed.
3. Shared Solidity semantic resolution: address storage aliases, imported types and helper effects across all consumers together.
4. Explicit model provenance and consistent outward writers: prevent unsupported assumptions from becoming confident claims in the final report.

The index is an exhaustive catalog of the discovered defect documents; the present-day verification is intentionally identified per finding. It is not a claim that all 252 historically repaired rows were rerun or that the residual list is exhaustive.
