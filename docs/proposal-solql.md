# Proposal / RFC: SolQL — a source-level code-query layer for Solidity

Status: **Draft / RFC** (for discussion, not an accepted decision) · Date: 2026-07-22
Relates to: the logic-programming layer (#1984 epic, #1997 wave 2) — this is the
question "how far does that layer go, and is the terminus a CodeQL-for-Solidity?"

## TL;DR

A full CodeQL-parity system for Solidity is a real, sizable project — but it is
**not greenfield** from where audit-core already sits, and the paradigm is
**already proven for the EVM**. audit-core supplies ~60% of the stack (the query
engine, provenance, SARIF, packaging, and the fact-extraction seam); the Solidity
*front-end* — the part CodeQL had to build once per language — is **free**, because
Slither already provides a real semantic IR (SlithIR). The genuinely new,
expensive work is exactly two things: a **unified semantic fact schema** derived
from that IR, and a **reusable interprocedural dataflow / taint framework** (plus a
query standard library). The dataflow framework is the multi-person-year moat that
makes CodeQL CodeQL; everything else is months, not years.

This doc scopes the project, maps each component to *have / reuse / build*, gives a
concrete first-cut fact schema and example queries, and proposes a phased plan with
an explicit "lite vs parity" scope split.

## Motivation — the gap

Solidity has three families of static analysis, and none of them is a
source-level, declarative, interprocedural, variant-analysis query system:

| Tool | Paradigm | Limitation for this niche |
|---|---|---|
| **Slither** | Imperative IR traversal (Python detectors over SlithIR) | You *write code* to find patterns; no declarative query surface; no variant-analysis-at-scale |
| **Semgrep** | Syntactic/structural pattern match (+ shallow taint) | Little interprocedural depth; per-site, not whole-program |
| **Gigahorse / MadMax / Vandal / Securify** | **Datalog over EVM *bytecode*** | Bytecode-level (no source constructs), scan-all-chain oriented, not a dev/in-repo/CI query workflow |
| **CodeQL** | OO-over-Datalog query language + global dataflow libraries | **No first-class Solidity support** |

The empty cell is: *declarative queries over **source-level** Solidity constructs,
interprocedural, with a reusable dataflow framework, provenance, and CI
integration.* That is what a "SolQL" would fill.

## Prior art — the paradigm is proven (this is the key context)

Datalog-based code-query for the EVM is not hypothetical. The same Souffle/Datalog
research lineage behind **Doop** (Java points-to analysis) built the EVM toolchain:

- **Securify** (ETH Zurich / ChainSecurity, CCS 2018) — semantic facts + declarative
  compliance/violation patterns over EVM. Effectively "CodeQL-lite for EVM."
- **Vandal** (UNSW, 2018) — bytecode → IR → **Souffle/Datalog** security analyses.
- **MadMax** (OOPSLA 2018) — Datalog gas-vulnerability queries run over *all of Ethereum*.
- **Gigahorse** (ICSE 2019) — a bytecode decompiler + Datalog analysis framework
  (Souffle), powering whole-chain scanning. "The Doop of EVM."

Takeaway: the engine + Datalog-over-EVM approach is a mature, at-scale reality. A
new project is not inventing the paradigm — it is **moving it to source level**,
making it **first-class and maintained**, and giving it **CodeQL's ergonomics**
(a query std-lib + a dataflow framework + in-repo/CI workflow).

## What it is / non-goals

**Is:** a declarative, source-level, interprocedural query layer for Solidity —
extract a semantic fact database from SlithIR, query it in Datalog against a
curated Solidity standard library, with why-provenance and SARIF output.

**Non-goals (at least initially):**
- Not a new Solidity front-end — reuse Slither/solc.
- Not a bytecode analyzer — that space is well served (Gigahorse et al.).
- Not a theorem prover / semantics framework — that is the p5 formal lane (Halmos,
  SMTChecker, KEVM/Kontrol).
- Not, in the MVP, a new surface *language* — start on Datalog (Souffle), add a
  friendlier surface only if adoption warrants it.

## Architecture — the component stack

```
 Solidity source
      │
      ▼
 ┌─────────────────────┐   REUSE (free): Slither/solc already give a real
 │ Front-end / extractor│   semantic IR — AST, SSA (SlithIR), CFG, call graph,
 │  (Slither / SlithIR) │   data-dependency. The part CodeQL builds per language.
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐   BUILD: a stable, documented relational schema derived
 │  Semantic fact schema│   from SlithIR (functions, statements, calls, storage,
 │  (the relational IR) │   CFG edges, def-use). The load-bearing new artifact.
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐   HAVE: audit-core's pure-Python Datalog engine (#1985)
 │    Query engine      │   for correctness/provenance; Souffle backend (#2009)
 │ (Datalog + Souffle)  │   for scale. Recursion, stratified negation, aggregates.
 └─────────┬───────────┘
           ▼
 ┌─────────────────────┐   BUILD: a curated library of Solidity predicates
 │ Query standard library│  (external_call, storage_write, reachable, calls, …)
 │  + dataflow framework │   and — the moat — a reusable interprocedural
 └─────────┬───────────┘   taint/dataflow framework (sources/sinks/sanitizers/steps).
           ▼
 ┌─────────────────────┐   HAVE: provenance (#1989), SARIF export, MCP/CLI packaging,
 │  Output / packaging  │   the diff-review + variant-analysis harness scaffolding.
 └─────────────────────┘
```

### Component-by-component: have / reuse / build

| Component | Status |
|---|---|
| **Query engine** (recursion, stratified negation, aggregates) | **Have** — pure-Python engine (#1985) + planned Souffle backend (#2009) |
| **Language front-end / extractor** | **Reuse (free)** — Slither/solc → SlithIR (SSA), CFG, call graph, data-dependency |
| **Semantic fact schema** (the relational IR) | **Build** — partially seeded by the shared fact layer (#2015) and the Slither taint adapter (#1988); needs a unified, documented schema |
| **Query standard library** (reusable Solidity abstractions) | **Build** — new, sizable, but incremental |
| **Global taint / dataflow framework** | **Build — the hard, expensive part.** #1988 (Slither-IR taint) is a seed, not a framework |
| **Provenance / SARIF / CI packaging** | **Have** — #1989, `export_sarif`, `review_diff`, MCP/CLI |

## First-cut semantic fact schema (derived from SlithIR)

Base relations (extracted once per target; ids are opaque strings):

```
contract(C, name, kind)                      // kind: contract|library|interface
function(F, C, name, visibility, mutability) // visibility: external|public|internal|private
modifier_applied(F, modName)
state_var(V, C, name, type, slot)

statement(S, F, index, kind)                 // kind: call|assign|require|return|if|loop|...
call(K, S, calleeContract, calleeFn, kind)   // kind: internal|external|lowlevel|delegatecall|staticcall
storage_read(S, V)
storage_write(S, V)
param(F, index, Var)
ret(F, index, Var)
assign(Dst, Src)                             // SlithIR def→use (SSA)
cfg_edge(S1, S2)
guard(S, condExpr)                           // require/if conditions
source_loc(S, file, line, col)               // for hunk-anchoring + SARIF
```

Derived / standard-library predicates (the reusable layer):

```
external_callable(F)      :- function(F, _, _, vis, _), (vis = "external" ; vis = "public").
external_call_stmt(S, F)  :- statement(S, F, _, "call"), call(_, S, _, _, k),
                             (k = "external" ; k = "lowlevel" ; k = "delegatecall").
cfg_reach(A, B)           :- cfg_edge(A, B).
cfg_reach(A, B)           :- cfg_edge(A, X), cfg_reach(X, B).
calls(F1, F2)             :- call(_, S, _, F2, _), statement(S, F1, _, _).
reachable_fn(F1, F2)      :- calls(F1, F2).
reachable_fn(F1, F2)      :- calls(F1, X), reachable_fn(X, F2).
taint(Src, Src)           :- taint_source(Src).
taint(Src, V)             :- taint(Src, U), assign(V, U).   // + interprocedural steps
flagged(Src, Sink)        :- taint(Src, V), sink(Sink, V), not sanitized(Src, Sink).
```

## Example queries (Datalog surface, MVP)

Reentrancy (CEI violation) — the classic, expressed declaratively:

```
// external call, then a storage write reachable after it, in the same
// externally-callable function, with no nonReentrant guard.
finding_reentrancy(F, Sx, Sy) :-
    external_callable(F),
    external_call_stmt(Sx, F),
    statement(Sy, F, _, _), storage_write(Sy, _),
    cfg_reach(Sx, Sy),
    not modifier_applied(F, "nonReentrant").
```

Taint (untrusted input reaching a privileged sink) — one join over the framework:

```
finding_taint(Src, Sink) :- flagged(Src, Sink).
```

Every finding carries its why-provenance (the leaf facts + rules), exactly as the
existing logic layer already produces.

## Scope tiers (the "lite vs parity" split)

- **Tier 0 — today (audit-core).** Pure-Python Datalog engine, heuristic
  (regex/brace) facts, `.dl` rules, provenance, SARIF. = "CodeQL-lite with shallow
  facts." Already shipped.
- **Tier 1 — MVP "SolQL-lite" (months).** SlithIR-derived semantic fact schema +
  Souffle backend + a curated predicate std-lib + intraprocedural analysis + shallow
  interprocedural (call-graph reachability) + provenance + SARIF. Reuses the
  audit-core engine. **This is the high-ROI target.**
- **Tier 2 — "SolQL" (person-years).** A real interprocedural taint/dataflow
  framework (sources/sinks/sanitizers/barriers/steps; field- and some
  context-sensitivity), a large std-lib, whole-corpus variant analysis. This is the
  dataflow moat that makes it CodeQL-competitive.
- **Tier 3 — parity+ (optional).** A friendlier query-language surface (QL-like),
  IDE/CI query packs, and **incremental (differential) evaluation** for cheap
  re-audit-on-diff.

## What audit-core already contributes (reuse inventory)

- **Engine** — pure-Python Datalog (`logic/datalog.py`, #1985) with stratified
  negation, comparison builtins (#2010), and semi-naive fixpoint.
- **Scale backend** — the Souffle-backend design (#2009), still pending only on the
  binary being reachable in the build environment.
- **Provenance** — `logic/provenance.py` (#1989): leaf facts + proof trees per finding.
- **Semantic-IR seeds** — the Slither data-dependency taint adapter (#1988) and
  `graph_datalog` reachability/cycle/diamond relations (#2016).
- **Fact-layer seam** — the shared p3 fact-extraction layer (#2015), the drop-in
  point for a semantic (SlithIR) fact source.
- **Output/packaging** — SARIF export, the PR-native `review_diff` harness (the
  natural variant-analysis / CI surface), and the MCP/CLI distribution.

## Phased plan

- **M0 — Schema spec.** Freeze the base relation set above against SlithIR's actual
  API; document it; write a golden extractor test on a small fixture.
- **M1 — Extractor.** SlithIR → facts. Emit the base relations for a real target;
  validate counts/shape.
- **M2 — Std-lib + parity port.** Author the derived-predicate std-lib; port 3–4
  existing audit-core detectors (e.g. reentrancy, unchecked-transfer, an
  access-control check) to declarative queries over the semantic facts and show
  output parity/improvement vs the heuristic versions.
- **M3 — Dataflow framework MVP.** A configurable source/sink/sanitizer taint
  framework with interprocedural steps (parameter/return propagation via the call
  graph). This is where the effort concentrates.
- **M4 — Scale + variant analysis.** Souffle backend; run a query across a corpus of
  contracts; wire into `review_diff` for PR-native variant checks.
- **M5 — Packaging.** Query packs, docs, SARIF/CI, optional friendlier surface.

## Risks & open questions

- **Fact soundness ceiling.** The analysis is only as sound as SlithIR. Slither has
  known blind spots (inline assembly, some cross-contract/inheritance/dynamic
  dispatch). Queries must be honest about "heuristic vs sound" per predicate.
- **The dataflow framework is genuinely hard.** CodeQL's dataflow library is its
  moat *because* it took years. Matching its depth (field-sensitivity, flow
  through storage, cross-contract) is the real cost; decide deliberately how far to
  chase it vs. staying "lite."
- **Licensing.** Slither is **AGPL-3.0**. Reusing it in a *distributed / hosted*
  product has copyleft implications a spinout must plan for (an in-house audit-core
  subsystem is a different calculus than a shipped standalone tool).
- **Adoption vs incumbents.** Slither (imperative depth), Semgrep (deployed breadth),
  Certora (formal). The differentiator must be crisp: *declarative + interprocedural
  + variant-analysis + provenance at source level.*
- **Maintenance.** Tracking solc/Slither/SlithIR changes is ongoing cost.

## Build-in-place vs. spin out

Two valid framings, differing in packaging not invention:

- **Evolutionary (recommended to validate).** Grow audit-core's Datalog layer:
  add the SlithIR fact source behind the #2015 seam, build the std-lib, port a few
  detectors. This *is* SolQL-lite, in place, low-risk, and immediately useful to the
  pipeline — and it de-risks the concept before any spinout.
- **Spun out.** Extract engine + schema + query surface into a standalone project
  reusing audit-core's engine. New repo, but a large head start (engine + Slither
  front-end already solved). Do this only after the evolutionary MVP proves value.

## Recommendation

Pursue **Tier 1 evolutionarily inside audit-core** (M0–M2): a SlithIR-derived
semantic fact schema behind the existing fact-layer seam, a small Solidity
predicate std-lib, and 3–4 detectors ported to declarative queries to prove
parity. That is a few months on top of what already exists, it directly upgrades
the pipeline's soundness (heuristic → semantic facts), and it is the honest
minimum that demonstrates whether a full SolQL is worth the dataflow-framework
investment (Tier 2). Treat the standalone "SolQL" and the CodeQL-parity dataflow
library as a *second* decision, taken only after the MVP lands.
