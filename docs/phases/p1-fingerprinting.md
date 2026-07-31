# Phase 1 — Fingerprinting

**Purpose.** Build a risk-oriented map of the target — framework, ERCs, actors, value
flow, dependencies, architecture, lineage — and emit the signature-level source
`skeleton`, so the audit is oriented *before* anyone reads a contract top-to-bottom.

**Position:** [p0](p0-scoping.md) → **p1 Fingerprinting** → [p2](p2-threat-modeling.md)

This is the deep-dive companion to the [`## p1` section of the playbook](../phases.md). It
expands the tool surface, the methodology, the artifacts and the subagent team. p1 is the **heaviest
phase for orientation tooling** — 30 MCP tools — because everything downstream (the threat
model, the review lanes, the exploit work) is only as good as the map produced here.

## What it does

p0 froze *what is in scope*. p1 answers **what it is, who can do what, where value moves,
and which code to read first** — the four questions that make the rest of the audit
efficient:

- **What it is** — protocol category (lending / AMM / bridge / vault / …), the ERCs it
  implements, the compiler/toolchain, the upgrade model, and whether it is a fork of a
  known upstream.
- **Who can do what** — the privileged-role/actor map, the auth model
  (`Ownable`/`AccessControl`/custom), and which privileged paths touch value or upgrades.
- **Where value moves** — custody points, fee/accounting math, the token surface and every
  token weirdness (fee-on-transfer, rebasing, non-standard return) the system must
  tolerate, plus the MEV/slippage and oracle exposure.
- **What to read first** — a reading order into p4, ranked by value-at-risk × complexity,
  keyed to the `skeleton` so a reviewer opens full bodies only where they matter.

The output is not a pile of scans — it is a synthesized map the [`fingerprint-analyst`](#subagent-team)
hands to threat modeling.

## Inputs

- `p0_scoping/scope.json` — the effective in/out-of-scope surface, declared actors,
  dependencies, and upgrade model to fingerprint against.
- `p0_scoping/target-profile.json` — protocol type and attacker objectives, to bias
  detector routing.
- `p0_scoping/provenance.json` — a provenance red flag (unpinned dep, bytecode mismatch,
  hidden fork) caps how far p1's source-derived map can be trusted.
- The repo itself — sources, build files, existing tests.

See [artifacts](../artifacts.md) for every field these consume.

## Methodology

The engine is a set of deterministic scanners. **You are the reasoning layer** that routes
them by what the code is, and that synthesizes the artifacts. `/fingerprint` opens with `set_phase("p1")`
and follows this order.

### 1. Environment + skeleton (do these first)

- **`environment_setup`** — detect compiler / build system / test framework, run
  `forge build` (or Hardhat), run the existing suite → `environment.json`. Establishes
  whether the code even compiles and what the test baseline is.
- **`skeleton`** — emit `skeleton.md`: every contract / interface / library / module, its
  declarations (state, events, errors, structs, enums, traits), and every function/modifier
  **signature with the body elided** to `{ /* N lines */ }`, doc comments preserved
  verbatim. It is a **light brace-matcher, no compiler** — it blanks string/comment content
  to find real braces, so it works on partial or non-compiling trees. Covers Solidity plus
  the brace-based packs: Rust (Solana/CosmWasm/ink!/Soroban/Stylus), Cairo, Move, Sway,
  Aiken, and TON (FunC + Tact). **Read `skeleton.md` before any source** — it is the whole
  control surface at ~10–20% of raw-source tokens.

### 2. Surface scan, then route by category

`surface_scan` classifies protocol category, ERCs, nSLOC, inheritance, and in/out-of-scope
→ `fingerprint.json`. **Route the rest by what it finds** rather than running everything:

| If `surface_scan` shows… | Run |
|---|---|
| access / privilege | `control_plane_scan` → `actors.json` |
| value-moving | `value_flow_scan`, `token_compatibility_matrix`, `read_only_reentrancy`, `composability_scan` (+ `permit2_scan`, `integration_packs_scan` when relevant) |
| upgradeable | `storage_layout_viz` (+ `storage_layout_diff` for an upgrade), `erc_compliance` |
| deps / coverage | `dependency_scan`, `test_scan`, `forge_coverage` / `hardhat_coverage` |
| structure / lineage | `graph_analysis`, `selector_fingerprint`, `similarity_fingerprint`, `fork_delta` |

### 3. Map actors & the access model

`control_plane_scan` extracts privileged roles, the auth model, and unprotected
entrypoints → `actors.json` (`actors`, `trustBoundaries`, `authModel`,
`missingAuthFunctions`). Distinguish *trusted-by-design* admin power from an *unintended*
privileged path — the latter is already a lead.

### 4. Trace value flow

`value_flow_scan` maps custody, fee-extraction points, the accounting model, rounding
strategy, oracle risks, and MEV exposure → `value-flow.json`. The **composability suite**
sharpens the token surface: `token_compatibility_matrix` (per-function weird-token
tolerance), `return_value_assumptions` (unchecked external-call returns),
`read_only_reentrancy` (view-function reentrancy loci), `permit2_scan`,
`integration_packs_scan` (version-specific integration hazards), aggregated by
`composability_scan`.

### 5. Fingerprints, architecture & lineage

The **fingerprint family** — `metadata_fingerprint`, `selector_fingerprint` (selector
collision/shadowing), `abi_fingerprint`, `structural_fingerprint` (AST), and
`similarity_fingerprint` (cross-contract clone detection) — all fold into
`fingerprint.json`. `fingerprinting_questions` runs the 20 attack-surface questions →
`attack-surface.json`. The **viz** tools (`source_level_arch_viz`, `storage_layout_viz`,
`bytecode_arch_viz`) render call/inheritance/sequence graphs and storage maps into
`visualizations.json`; `graph_analysis` parses those into structured facts (call graph,
CFG/DFG, tainted value flows, read-only-reentrancy sites) → `graph-analysis.json`.
`fork_delta` detects a canonical upstream (Uniswap/Compound/Aave/Solmate/OZ/…) and ranks
the modified hunks — **the bug usually lives in the diff** (route to
[`/fork-delta`](../phases.md)). `zk_provenance` checks verifier-key/ceremony provenance for
ZK targets.

### Fork-delta upstream resolution

The registry under `json/forkbases/` is a **lineage registry**: it records what an upstream
is and where to get it, not a vendored copy of its source. When a matched base has no
vendored snapshot, `fork_delta` **clones it into a local cache** and diffs against the tree
pinned by the descriptor's `version`. This is the only p1 stage that touches the network.

| | |
|---|---|
| `AUDIT_CORE_OFFLINE=1` | Disable fetching. A base with no vendored snapshot then reports `snapshotAvailable: false` and contributes no hunks, exactly as before. |
| `AUDIT_CORE_FORKBASE_CACHE` | Override the cache directory (default `$XDG_CACHE_HOME/audit-core/forkbases`). |

Fetching degrades gracefully. No network, no `git`, an unreachable host or a bad ref all
leave the identification intact and the diff empty, and the phase never fails on it. The
artefact's `upstreams` block records the **resolved commit** for every base actually
fetched, so a live resolution still yields a reproducible run.

Each changed hunk carries a `noise` flag. Migration churn (`override`/`virtual` from a
compiler bump), consistent symbol renames, and revert-message rewording are classified as
`migration` / `rename` / `cosmetic-string` and sort strictly below every semantic hunk —
they are **demoted, never hidden**, since the classification is a heuristic and a suppressed
hunk is how a real change goes missing. On a Compound V2 fork this separates 30 semantic
hunks from 99 noise ones, putting an injected admin setter at the top of the queue instead
of a `Comp`→`Blo` rename.

Add a base with `scripts/gen_fork_base.py`, which reads a checkout of the upstream and
extracts each contract's surface with the same extractor the matcher runs against targets.
Register the **variants** an upstream ships (Compound's `ComptrollerG1..G7`): with them in
the registry, coverage picks the generation a fork actually derives from.

## Tools

The p1 gate exposes **31 MCP tools**. The names below are the MCP handles, and each has a
dash-cased CLI twin (`value_flow_scan` ⇄ `audit-core value-flow-scan`, alias `vf`).
p1 is a large group but not the largest — `p3-scan:core` alone has 36 tools and the
p3 family totals 80, which is why p3 is described everywhere else as the one fat
phase. (#2715, #2720, #2980) Full schemas in the [MCP reference](../mcp-reference.md) and [CLI reference](../cli-reference.md);
the `*_scan` detector internals in [detectors](../detectors.md).

| Theme | Tools |
|---|---|
| Environment / skeleton | `environment_setup`, `skeleton` |
| Surface & routing | `surface_scan`, `control_plane_scan`, `value_flow_scan`, `dependency_scan`, `test_scan`, `doc_recon` |
| Fingerprints | `metadata_fingerprint`, `selector_fingerprint`, `abi_fingerprint`, `structural_fingerprint`, `similarity_fingerprint`, `fingerprinting_questions` |
| Coverage / viz | `forge_coverage`, `hardhat_coverage`, `source_level_arch_viz`, `storage_layout_viz`, `storage_layout_diff`, `bytecode_arch_viz`, `graph_analysis` |
| Compliance / composability | `erc_compliance`, `return_value_assumptions`, `token_compatibility_matrix`, `read_only_reentrancy`, `permit2_scan`, `integration_packs_scan`, `composability_scan` |
| Lineage | `fork_delta`, `zk_provenance` |
| Negative space | `value_flow_completeness` — sinks with no drain, locks never cleared |

**Terse returns are on** (`AUDIT_CORE_MCP_TERSE=1`), so each tool writes its artifact and
returns a digest plus an `audit://<name>` resource URI. Read the full JSON only when you
need detail. Every tool degrades gracefully with a `skippedReason` when a binary such as
sol2uml, Heimdall or forge is absent. Note the skip and keep going.

## Outputs

All under `audit-output/p1_fingerprinting/` as `.json` (+ rendered `.md`). Schemas and
load-bearing fields in [artifacts](../artifacts.md).

| File | Class | Purpose |
|---|---|---|
| `fingerprint.json` | `Fingerprint` | Category, ERCs, compiler, upgrade model, fingerprint families (fold target for the surface + fingerprint scans) |
| `actors.json` | `Actors` | Privileged roles, auth model, trust boundaries, unprotected entrypoints |
| `value-flow.json` | `ValueFlow` | Custody, fees, accounting/rounding, oracle risk, MEV, token-compatibility matrix |
| `attack-surface.json` | `AttackSurface` | Enumerated entry points, async boundaries, lifecycle/timing deps, coverage |
| `environment.json` | `Environment` | Framework, compiler settings, build result, test baseline, coverage |
| `graph-analysis.json` | `GraphAnalysis` | Call/inheritance graphs, CFG/DFG facts, tainted flows, read-only-reentrancy loci |
| `visualizations.json` | `Visualizations` | Rendered call/inheritance/sequence graphs, storage maps, CFG/DFG, decompilations |
| `erc-compliance.json` | `ErcComplianceMatrix` | Per-standard conformance checks with pass/fail/warning tallies |
| `recon.json` | `Recon` | Prior audits, related exploits, spec drift, git-history hotspots |
| `storage-layout-diff.json` | `StorageLayoutDiffReport` | Upgrade-safety storage-slot diff (`__gap`, collisions, `safe` verdict) |
| `fork-delta.json` | *(element)* | Fork base + risk-ranked `reviewOrder` of changed hunks |
| `zk-provenance.json` | `ZkProvenance` | Circuit ↔ verifying-key provenance (regenerate-and-match) |
| `skeleton.md` (+ `.json`) | — | Signature-level source map, bodies elided — **read first** |
| composability outputs | — | `composability.json`, `composability-assumptions.json`, `token-compatibility.json`, `permit2-usage.json`, `integration-hazards.json`, `read-only-reentrancy.json` |

## Subagent team

`/fingerprint` delegates to **`fingerprint-analyst`** (lead), which fans out **in
parallel** to four specialists then synthesizes the system map. See [subagents](../subagents.md)
for each brief and least-privilege tool scope.

| Agent | Role |
|---|---|
| ★ `fingerprint-analyst` | Lead — fuses recon into "what it is, who can do what, where value moves, what to read first"; produces the ranked reading order |
| `value-flow-analyst` | Custody, token handling, fees, MEV/slippage surface; the token weirdness the system must tolerate |
| `access-model-analyst` | Roles, privileges, trusted computing base; which privileged paths touch value/upgrades |
| `dependency-analyst` | External deps + the protocols/versions composed with; version-specific integration hazards |
| `fork-lineage-analyst` | Detect the canonical upstream and rank the modified code — "the bug lives in the diff" (`fork_delta`, `similarity_fingerprint`, `surface_scan`) |

## Running it

Drive it with the slash command (delegates to the lead), or call the tools directly.

```
/fingerprint <path-to-repo>
```

Equivalently, step through the load-bearing tools (MCP shown; CLI twins are dash-cased):

```
set_phase("p1")
environment_setup(repo=…)     # compiler/build/test baseline → environment.json
skeleton(repo=…)              # → skeleton.md  ← read this before any source
surface_scan(repo=…)          # category, ERCs, nSLOC → fingerprint.json
# then route by category (see the routing table above):
control_plane_scan(repo=…)    # access/privilege → actors.json
value_flow_scan(repo=…); token_compatibility_matrix(repo=…); read_only_reentrancy(repo=…)
dependency_scan(repo=…); test_scan(repo=…); forge_coverage(repo=…)
graph_analysis(repo=…); similarity_fingerprint(repo=…); fork_delta(repo=…)
```

The fully-automated CLI path is `audit-core run` (`run_pipeline`), which sweeps p0→p3.
**Read `skeleton.md` first** for the token-cheap source map, then read each
`audit://<name>` resource you actually need.

## What good looks like

A risk-oriented map where **every value-moving path, privileged actor, and external
dependency is named** and the review-worthy contracts are ranked — surfacing the token
weirdness the system must tolerate, read-only-reentrancy exposure, any claimed-but-broken
ERC conformance, and any fork lineage worth diffing before a line of source is read
top-to-bottom. The actor and value maps are **concrete, not generic**; the reading order
is keyed to skeleton loci with a value-at-risk × complexity rationale.

## Gotchas

- **Read `skeleton.md` first.** It lists every signature with bodies elided; open a full
  body only where the map points you. Skipping it wastes code-reading tokens.
- **Route detectors by category — do not run everything blindly.** `surface_scan` decides
  which of the value-flow / access / upgrade / lineage lanes to run.
- **Fork status changes the whole plan.** If `surface_scan`/`similarity_fingerprint` smell
  a fork, run `fork_delta` and hand p4 the diff `reviewOrder` — the bug usually lives in
  the modified hunks, not the untouched upstream.
- **Separate trusted-by-design from trust bug.** Record admin power as a trust *assumption*
  (p7 disputes bounty claims against it later), not as a finding.
- **Coverage tools degrade quietly.** A missing `forge`/`slither`/sol2uml just yields a
  `skippedReason`; surface the skip so a thin `graph-analysis.json` is not mistaken for a
  clean bill.
- **Pack targets.** For non-EVM code, `skeleton` still works (brace-based packs), but route
  the full fingerprint through the ecosystem pack — see [`/pack-audit`](../phases.md).

## See also

- [The playbook — `## p1`](../phases.md) · [Phase 0](p0-scoping.md) · [Phase 2](p2-threat-modeling.md)
- [MCP reference — `p1` group](../mcp-reference.md) · [CLI reference — `p1`](../cli-reference.md)
- [Artifacts — `p1`](../artifacts.md) · [Detectors](../detectors.md) · [Subagents — p1 team](../subagents.md)
