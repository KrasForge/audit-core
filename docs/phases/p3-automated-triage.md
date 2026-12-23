# Phase 3: Automated triage

Deep-dive companion to the [`## p3` section of the playbook](../phases.md). Phase 3 is
the pipeline's **noise-to-signal gate**: run every wrapped static analyzer plus the
curated source-level `*_scan` producers, fold the raw hits into one
`static-analysis.json`, then dedup / cross-reference / false-positive-classify them into a
risk-ordered manual-review queue. It is the one *fat* phase (its scanner surface dwarfs
every other phase's), and the whole point is that a human never reads raw detector output:
they read the triaged queue this phase emits.

**Position:** after [p2](p2-threat-modeling.md), before [p4](p4-manual-review.md)

---

## What it does

1. **Sweep.** Run the wrapped external analyzers (`standard_static_analyzers`) and the
   source-level detector passes (`scan_all`, or targeted `*_scan` re-runs). Every pass
   folds one named `StaticAnalysisRun` into a single `static-analysis.json`.
2. **Triage.** Deduplicate hits by locus, cluster the same root issue reported by several
   tools, classify each as true positive / false positive / needs-manual-confirmation, and
   cross-reference survivors against the p2 threat model.
3. **Prioritise.** Emit `triage.json`: the deduped, FP-classified, risk-ordered queue that
   [Phase 4](p4-manual-review.md) actually reads. Category-benign noise (e.g. a reentrancy
   flag on a function already inside a lock) is filtered out with a rationale, not silently
   dropped.

The framework runs the tools. You are the reasoning layer that separates the true
positives from the noise. A detector label alone is never trusted. The triage step opens
the cited `file:line` and reads it.

---

## Inputs

| From | Artifact | Used for |
|---|---|---|
| [p1](../phases.md) | `fingerprint.json`, `actors.json`, `value-flow.json`, `attack-surface.json` | Route scanners by protocol category / ERCs. Know which loci move value |
| [p1](../phases.md) | `skeleton.md` | Orient on the control surface before opening a cited body |
| [p2](p2-threat-modeling.md) | `threat-model.json`, `invariants.json` | Cross-reference a hit against catalogued invariants + risk clusters to rank it |
| none | the in-scope source | The scanners' actual input (gathered once, fed to every pass) |

Phase 3 consumes `p1_fingerprinting/*.json` and `p2_threat_modeling/*.json`. A hit that
breaks a catalogued invariant, or lands in a high-risk cluster, outranks an isolated lint.

---

## Methodology

**The analyzer sweep.** Two producers cover the surface:

- **`scan_all`** runs every *curated* source-level detector pass in one shot. The sources
  are gathered once and fed to each pass's uniform findings entry point. The curated set is
  a deliberately zero-false-positive vulnerability sweep. Four passes with a `scan_findings`
  entry point are held out of the aggregate on purpose, kept as opt-in standalone runs so
  the aggregate stays zero-FP:
  `vyper_scan` (scans `.vy` sources the Solidity gatherer never collects),
  `code_hygiene_scan` and `process_defect_scan` (informational hygiene: magic numbers,
  evaluation order, missing NatSpec, which fire on clean idiomatic code),
  and `pause_coverage_scan` (advisory: an un-paused permissionless value path is often a
  deliberate design, indistinguishable at the source level from a forgotten guard).
- **`standard_static_analyzers`** wraps the external analyzers (Slither / Aderyn / Wake /
  solhint / Mythril / semgrep) and folds their findings into the same `static-analysis.json`.
  A dedicated `reentrancy` pass adds classic / read-only / cross-function reentrancy graph
  analysis (run separately from `scan_all`). See [external tools](../external-tools.md) for
  what each binary contributes and how it degrades when absent.

**Folding.** Every pass appends a `StaticAnalysisRun` (`tool`, `command`, `pathFilters`,
`findings`) to `static-analysis.json`, which also carries a `reentrancyLockScope` block (so
triage can filter lock-aware false positives) and a `degraded` flag when an analyzer was absent.

**TP/FP triage** (`triage_workflow`, or its CLI stages `cross-referencing`, then
`fp-classification`, then `triage-output`):

1. **Dedup & cluster** by `file :: function :: classification`. Collapse one root issue
   reported by N tools into one lead.
2. **Classify** each finding against the *actual code*. Open the `file:line`. Do not trust
   the label.
3. **Cross-reference the threat model.** Note which invariant each real finding threatens.
4. **Filter known noise:** gas/style/informational hits and category-benign patterns.
5. **Rank** survivors by (breaks-invariant, severity, exploitability, confidence).

See [detectors](../detectors.md) for the family-by-family account of what each scanner emits,
its severities, and its per-detector logic.

---

## Tools

`set_phase("p3")` keeps the orchestration group visible (20 tools, or 46 counting the
always-on `core` utilities) and hides the 74 scanners. `scan_all` deliberately lives in
`p3` rather than `p3-scan`, so it stays visible and still runs every curated pass. Full
schemas are in the [MCP reference › p3](../mcp-reference.md), and the CLI names in
[CLI reference › p3](../cli-reference.md).

| Orchestration tool | What it does |
|---|---|
| `standard_static_analyzers` | Wrapped Slither / Aderyn / Wake / solhint / Mythril / semgrep, folds into `static-analysis.json` |
| `custom_pattern_matching` | Semgrep categories / CodeQL / custom Slither detectors, folds into `static-analysis.json` |
| `bytecode_evm_analysis` | Bytecode / EVM analysis (Heimdall, Mythril bytecode) |
| `mythril_analysis` | Mythril symbolic execution: its own pass, not part of `standard_static_analyzers`. Minutes per contract, self-caps at 10 targets |
| `circomspect_analysis` | circomspect over the target's Circom sources: unconstrained / under-constrained signals, non-strict `Num2Bits`, unconstrained `LessThan` and division. With `circom_scan` (the toolchain-free constraint-shape floor, run by `scan_all`) one of the two passes that read circuit *constraints* — `precompile_crypto_scan` and `fiat_shamir_scan` read the Solidity verifier instead. Applies only to a target shipping `*.circom` |
| `smtcheck` | solc's built-in SMTChecker (CHC/BMC): per-line overflow / underflow / divByZero / out-of-bounds / reachable-assert. Picks the newest cached solc the target pragmas all admit, probes which model-checker options that binary accepts, and folds one run row into `static-analysis.json` |
| `viz_arch_extraction` | Visualization & architecture extraction, writes `visualizations.json` |
| `scan_all` | Run every curated source-level `*_scan` pass in one shot |
| `reentrancy` | Dedicated reentrancy pass (classic / read-only / cross-function) |
| `triage_workflow` | Full triage: dedup, cross-ref, FP-classify. Writes `triage.json` (+ `triage-summary.md`) |
| `cross_referencing` | Cross-reference findings against the threat model, writes enriched `triage.json` |
| `fp_classification` | False-positive classification, writes enriched `triage.json` |
| `triage_output` | Final risk-ordered manual-review queue, writes `triage.json` |
| `correlate` | Declarative promotion: findings ⋈ threat model (promote / needs-review / blocked), writes `correlation.json` |
| `known_exploit_matching` | Match loci against a known-exploit corpus, writes `known-exploit-matches.json` |
| `coverage_analysis` | Line / branch / function coverage gaps over the in-scope surface, writes `coverage-analysis.json` |
| `solql_query` | SolQL-lite declarative detectors over the AST fact schema, each finding carrying the facts its rule fired on, writes `solql.json` and folds into `static-analysis.json` |
| `negative_space` | The missing-mechanism family by negation-as-failure (stuck value, permanent lock, dead write, uninitialized read, unguarded sink, missing staleness check, unpausable mutation), writes `negative-space.json` and folds into `static-analysis.json` |
| `monotonicity` | Per-variable monotonicity over the transition relation: `non-decreasing` / `non-increasing` verdicts become Houdini candidates, a name that promises a direction the code does not hold becomes a p4 lead, and a decided direction lowers to a p10 monitor seed, writes `monotonicity.json` |
| `detector_benchmark` | Precision / recall of every source-level detector over the labeled corpus |

**The `p3-scan:*` scanner sub-groups (74).** Because Phase 3 alone owns the scanner
surface, the individual `*_scan` producers are gated into four domain sub-groups. You opt
into one only for a targeted single-scanner re-run (e.g. after fingerprinting
flagged a specific risk area). Otherwise `scan_all` covers them:

| Sub-group | Count | Selector | Domain |
|---|---|---|---|
| `p3-scan:core` | 41 | `set_phase("p3-scan:core")` | General Solidity vuln classes (`access_scan`, `arithmetic_scan`, `oracle_scan`, `proxy_scan`, `mev_scan`, `dos_scan`, …) |
| `p3-scan:erc` | 13 | `set_phase("p3-scan:erc")` | Token / vault / permit / signature standards (`erc20_scan`, `erc777_scan`, `vault_scan`, `permit_scan`, …) |
| `p3-scan:aa` | 7 | `set_phase("p3-scan:aa")` | Account abstraction & smart accounts (`aa_scan`, `eip7702_scan`, `safe_module_scan`, …) |
| `p3-scan:crypto` | 13 | `set_phase("p3-scan:crypto")` | Precompiles / ZK / hooks / cross-chain / restaking, plus the EVM-opcode-semantics passes (`restaking_scan`, `precompile_crypto_scan`, `transient_scan`, `blob_scan`, …) |

`set_phase("p3-scan")` exposes all four at once, and `list_tool_groups` prints every group
with its count. The [MCP reference](../mcp-reference.md) enumerates the 74 scanner handles,
and [detectors](../detectors.md) documents what each one **finds**. This doc does not
re-describe them.

---

## Outputs

All under `audit-output/p3_automated_triage/` (`.json` + rendered `.md`). Field-level schemas:
[artifacts › p3](../artifacts.md).

| File | Class | Load-bearing fields |
|---|---|---|
| `static-analysis.json` | `StaticAnalysis` | `runs` (per-tool `StaticAnalysisRun`), `customRuleSets`, `reentrancyLockScope`, `degraded` |
| `triage.json` (+ `triage-summary.md`) | `Triage` | `confirmedLeads`, `suspicious`, `dismissed` (FP + rationale), `extraReviewTargets`, `degraded` |
| `known-exploit-matches.json` | `KnownExploitReport` | `matches`, `patternsChecked`, `highConfidenceCount` |
| `coverage-analysis.json` | `CoverageAnalysis` (element) | Coverage gaps over the in-scope surface (nested type, not a top-level artifact) |

`triage.json` is the phase's headline output, the queue [Phase 4](p4-manual-review.md)
executes. Nothing is silently dropped: dismissed hits carry a `DismissedItem` rationale.

---

## Subagent team

The `/triage` command delegates the reading-heavy work to a two-agent team so raw detector
output never floods the main thread. See [subagents › p3](../subagents.md).

| Agent | Role |
|---|---|
| ★ `triage-analyst` (lead) | Dedup + cluster by locus, TP/FP-classify against the actual code (opens each cited `file:line`), filter known noise |
| `threat-xref-prioritizer` | Cross-reference the survivors against the threat model, producing the risk-ordered manual-review queue |

The lead does not re-run tools. It turns the already-folded `static-analysis.json` into
a trustworthy queue, then hands the survivors to `threat-xref-prioritizer` for the final
risk ordering.

---

## Running it

- **Slash command:** `/triage <repo>` starts `set_phase("p3")`, runs the analyzers, reads
  `static-analysis.json`, delegates to `triage-analyst`.
- **CLI:** `audit-core scan-all <repo>` for a single sweep, or `audit-core run <repo>`
  (`run_pipeline`) to run the fully-automated phases 0–3 unattended.

```bash
# Phase 3, MCP-driven (inside a Claude Code session)
set_phase("p3")
standard_static_analyzers(repo="/path/to/target")   # wrapped Slither/Aderyn/Mythril/…
scan_all(repo="/path/to/target")                    # every curated *_scan pass
reentrancy(repo="/path/to/target")                  # dedicated reentrancy graph pass
triage_workflow(repo="/path/to/target")             # → triage.json (+ triage-summary.md)

audit-core scan-all /path/to/target --output-dir /path/to/target/audit-output  # CLI sweep
```

Terse returns are on by default here: each tool writes its artifact and returns a compact
digest (counts + an `audit://<name>` resource URI). Read the full `static-analysis.json` via
that resource only when you need finding-level detail.

---

## What good looks like

A deduped, FP-classified, risk-ordered manual-review queue where:

- Every survivor cites a real `file:line` verified against the actual code, and one root
  issue reported by several tools is collapsed to a single lead.
- Each real finding names the invariant / risk cluster it threatens.
- Category-benign noise (a reentrancy flag under an existing lock, gas/style/informational
  lint) is dismissed with a stated reason, not dropped.
- Survivors are ranked by breaks-invariant, then severity, then exploitability, then confidence.

---

## Gotchas

- **A skipped analyzer is normal, not a failure.** Every wrapped tool no-ops with a
  `skippedReason` when its binary is absent (run [`/doctor`](../phases.md) first to set
  expectations). The artifact carries a `degraded` flag. Surface the skip and keep going.
- **Empty ≠ clean.** A scanner returning no findings can mean it did not run (missing binary)
  or did not apply, not that the code is safe. Check `degraded` / `skippedReason` before
  reading "0 findings" as an all-clear.
- **Do not trust the detector label.** Justify every TP/FP classification against the opened
  `file:line`. The label is a lead, not a verdict.
- **Filter category-benign noise.** The classic case is a "reentrancy" hit on a function
  already inside a lock. `reentrancyLockScope` exists precisely to filter these.
- **`scan_all` ≠ the whole scanner surface.** It runs 64 of the 74. Ten passes
  (`vyper_scan`, `code_hygiene_scan`, `process_defect_scan`, `pause_coverage_scan`,
  `spec_conformance_scan`, `taint_scan`, `interval_scan`, `conservation_scan`,
  `effect_scan`, `pragma_scan`) are held out to keep the
  aggregate zero-FP. Run them as opt-in standalone passes when you actually want
  hygiene/advisory signal, or, for `interval_scan`, a soundness proof over
  arithmetic sites rather than a heuristic.
- **Opt into a `p3-scan:*` sub-group only for a targeted re-run.** For a full pass, `scan_all`
  already runs the curated set. Do not unhide 74 scanners you will not call.

---

## See also

- [The playbook › p3](../phases.md), the consolidated per-phase tool table.
- [Detectors](../detectors.md), what every `*_scan` producer finds, by bug family.
- [MCP reference › p3](../mcp-reference.md), [CLI reference › p3](../cli-reference.md), full tool/subcommand surface.
- [Artifacts › p3](../artifacts.md), `StaticAnalysis` / `Triage` / `KnownExploitReport` schemas.
- [Subagents › p3](../subagents.md), the `triage-analyst` / `threat-xref-prioritizer` team.
- [External tools](../external-tools.md), wrapped analyzers + graceful degradation.
- Neighbours: [Phase 2 - Threat modeling](p2-threat-modeling.md), [Phase 4 - Manual review](p4-manual-review.md).
