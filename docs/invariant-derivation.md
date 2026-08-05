# Invariant derivation

How audit-core derives the properties a protocol must always hold, where each
method lives, and what is built versus open. An invariant is a predicate `I`
preserved across every valid step (`{I} S {I}`); deriving it is the act of
producing candidate `I`s from the target, and *discharging* it is deciding
whether a candidate is real before it becomes a fuzz/formal target.

This document is the reference map. It is deliberately honest about **status**:
several derivation domains that read as missing from a casual scan are in fact
implemented in `logic/absint/`, and a few methods that sound impressive for
smart contracts are the wrong tool for a flat storage word-map. Both are called
out.

## The organizing axis: soundness → phase

The field's derivation methods differ mostly on **soundness**, and that maps
cleanly onto phase placement as a candidate-space funnel:

- **Unsound / cheap, early (p1/p3).** Over-approximating or sampled methods —
  interval bounds, grammar mining, taint. Fast, prune the space and rank sites
  for free.
- **Semantic, target-specific (p2).** State machines, policies, trust
  boundaries. The invariants here are specific to *this* protocol, so they sit
  **above** the generic ceiling the shape/structure families hit.
- **Sound / expensive, late (p5).** SMT, trace mining, differential. Run only on
  the survivors, because they do not scale to the whole surface.

This funnel is *why* `invariant_discharge` and the Houdini inductiveness filter
sit before the fuzz campaign: they exist to cheaply kill degenerate candidates
so the expensive lane only sees plausible ones.

## The abstract-interpretation stack (`logic/absint/`)

A generic fixpoint engine (`engine.py`) with domains plugged in behind a
`Lattice` / `Refinable` Protocol (`widen` is a first-class method on the
interface). The domains, by expressiveness:

| Domain | File | Constraint form | Status |
|---|---|---|---|
| Sign | `sign.py` | `v {<,>,=} 0` | ✅ implemented |
| Interval | `interval.py` (#2103) | `v ≤ c` (non-relational) | ✅ implemented, surfaced as `interval_scan` (p3) |
| Zone | `zone.py` (#3099) | `vᵢ − vⱼ ≤ c` (difference-bound matrix) | ✅ implemented, widening, Floyd–Warshall closed |
| **Octagon** | — | `±vᵢ ± vⱼ ≤ c` | ❌ **gap** — is zone on a doubled variable set (#3351) |
| Karr (affine) | `karr.py` (#3098) | `Σ aᵢvᵢ = c` (exact rationals) | ✅ implemented, finite height (no widening needed) |
| Polyhedra | — | `Σ aᵢvᵢ ≤ c` | ❌ gap — low payoff for EVM (linear; misses `x·y=k` anyway) |
| Monotonicity | `monotonicity.py` (#3101) | per-var `const ⊑ {non-dec, non-inc} ⊑ ⊤` over the *transition* | ✅ implemented |

Two filters/miners share the same module:

- **Houdini** (`houdini.py`, #3093) — the inductiveness filter over the candidate
  pool. Given the abstract post-image of a transition, splits candidates into
  **proven** (drop from harness), **refuted** (a p6 lead, never a finding — an
  over-approximating domain cannot witness a concrete violation) and **unknown**
  (the fuzz queue).
- **Dynamic mining** (`invariant_synth.py`, #3083) — Daikon-style mining of
  conservation/ordering/bounds/monotonicity over *observed* states. Every seed is
  `verified: False`; the `_MIN_DISTINCT_STATES` guard refuses to mine a
  degenerate sample set. Sample source today is the Foundry fuzz lane only
  (`samples_from_forge_json` / `samples_from_decoded_logs`).

## The 11 derivation paradigms, mapped

Status is **Exists** (produces checkable candidates today), **Partial** (raw
material computed but not lowered, or only one sub-method), or **Gap**.

| Paradigm | Status | Where | Phase |
|---|---|---|---|
| **A1 Dynamic mining** (Daikon / Trace2Inv / statistical delta) | **Partial** — miner exists, only fuzz-lane samples | `invariant_synth` | p5 |
| **A2 Abstract interpretation** | **Exists** — sign/interval/zone/karr/monotonicity | `logic/absint/` | p3 (fact), p5 (derive) |
| **A3 SMT / inductive** (Houdini, CEGAR, Craig, ICE) | **Partial** — Houdini + z3 discharge + halmos/smtcheck/certora; CEGAR/Craig/ICE gap | `houdini`, `invariant_discharge`, `halmos_harness`, `smtchecker`, `certora_spec` | p5 |
| **A4 Neuro-symbolic** (neural generate + symbolic prune) | **Is the architecture** — the agent generates, discharge/halmos/certora prune; the PoC contract is the co-generation | whole pipeline | all |
| **A5 Spec / grammar mining** | **Exists** | `state_machine_analysis`, `erc_compliance`, `invariant_library`, `structural_fingerprint` | p1/p2 |
| **B1 Differential & metamorphic** | **Exists** | `differential_harness`, `metamorphic`, `fork_delta`, `vm_semantic_diff` | p5 |
| **B2 Separation logic / memory-shape** | **Partial** — collision *detection*, not proof; the EVM reduction is symbolic slot-aliasing | `storage_layout_viz`, `proxy_scan` (#3352) | p1/p3/p9 |
| **B3 Algebraic / group-theoretic** | **Partial** — constant-product only | `invariant_library` | p1/p5 |
| **B4 Slicing / dependency cone** | **Partial** — forward taint, no backward slice | `taint`, `taint_datalog` | p3 |
| **B5 Temporal / LTL-CTL** | **Partial** — machines/policies computed, lowered to *risks* not invariants | `state_machine_analysis`, `expected_policies`, `message_lifecycle` (#3355) | p2 (derive), p5 (check) |
| **B6 Compositional / assume-guarantee** | **Partial** — harnesses exist, no formal A-G | `two_instance_harness`, `cross_instance_invariants`, `oapp_integration` | p2/p5 |

### A4 is already the operating model, not a gap

The framework makes **no LLM calls** — the agent is the reasoning layer. So the
neuro-symbolic loop is the pipeline itself: the agent proposes invariants from
the code-property surface (skeleton + value-flow + threat model), and
`invariant_discharge` / `halmos` / `certora` break or verify them. The
"every reported finding ships a runnable PoC" contract is the invariant-test
co-generation. The lever is therefore a stronger symbolic pruner (A3) and better
facts for the generator (A5/B4/B5), not a neural candidate generator.

### Why two field-standard methods are the wrong tool here

- **Full polyhedra.** Linear-inequality-over-3+-variables is a thin residue once
  zone covers pairwise ordering and Karr covers affine equality; and the
  invariants that would justify the exponential machinery (AMM `x·y ≥ k`, share
  price) are *nonlinear* and escape any linear domain. Karr already holds the
  conservation fragment that matters.
- **Classical separation logic.** `⋆`, frames and shape analysis exist for
  dynamic heap allocation and pointer aliasing. EVM storage is a flat
  `2²⁵⁶ → 2²⁵⁶` word map with compile-time-deterministic layout, so region
  disjointness is *given* by the layout plus keccak injectivity. The right
  reduction is a symbolic slot-address non-aliasing analysis (#3352), not a
  separation-logic engine.

## By phase

- **p1 — static-structural facts.** `custody_structure` (#3323) ledgers,
  `fingerprint` shape, `erc_compliance`, `value_flow_completeness`,
  `storage_layout_viz` baseline. These are pure functions of the declarations —
  the facts every later derivation consumes.
- **p2 — semantic, target-specific.** `state_machine_analysis`,
  `expected_policies`, `trust_boundaries`, `assumption_liveness_analysis`,
  `config_interaction_analysis`, `message_lifecycle_analysis`,
  `cross_instance_invariants`. The leverage zone — above the generic ceiling.
- **p3 — routing, not derivation.** `interval_scan` (sound bounds),
  `taint` (def-use), `conservation_scan`, and correlation-based ranking
  (#3315). Prioritise which invariants to test; do not synthesise here.
- **p5 — execution- and feedback-derived.** `invariant_synth` (mining),
  `invariant_families` / `invariant_library` / `invariant_derivation` (the
  candidate sources), `houdini` + `invariant_discharge` (the gates),
  `metamorphic`, `regression_properties`, `differential_harness`.
- **p9 — `storage_layout_diff`** (#3312): layout-preservation against the p1
  baseline.

## The generic-derivation ceiling

`invariant_families.py` records the empirical limit, and it governs where
effort is worth spending:

- Shape-keyed (`invariant_library`): 25 invariants across 102 targets, 3
  non-trivial, **79% of targets get zero**.
- Structural families: closed set of three; consequence-bucket analysis caps
  coverage at **~12% of all bugs**, "however many families are written".
- Discipline (#3304): **no new family ships without a measured false-positive
  rate first** — `fam-no-residual-allowance` fired on 73% of the corpus before
  it was narrowed.

The lesson: adding more *generic* families does not move the needle. Net-new
coverage comes from **target-specific** derivation (p2 state machines / policies,
B5) and **execution-grounded** derivation (dynamic mining from real traces, A1) —
both above or outside the generic ceiling.

## Open work

| Issue | Item | Paradigm |
|---|---|---|
| [#3351](https://github.com/KrasForge/audit-core/issues/3351) | Octagon domain (sum-bounds via zone-doubling) | A2 |
| [#3352](https://github.com/KrasForge/audit-core/issues/3352) | Symbolic slot-aliasing (separation-logic reduction) | B2 |
| [#3353](https://github.com/KrasForge/audit-core/issues/3353) | Fork-history mining (Trace2Inv) | A1 |
| [#3354](https://github.com/KrasForge/audit-core/issues/3354) | Block-delta mining (statistical delta) | A1 |
| [#3355](https://github.com/KrasForge/audit-core/issues/3355) | State-machine / policy → temporal invariants | B5 |

Highest net-new coverage, in order: **B5** (#3355, target-specific, above the
ceiling), **A1 fork-history** (#3353, execution-grounded, infra already
present), then the A3 CEGAR/ICE upgrade to discharge (unfiled — fork-history
mining is its positive-trace supplier).
