# Invariant derivation

How audit-core derives the properties a protocol must always hold, where each
method lives, and what is built versus open. An invariant is a predicate `I`
preserved across every valid step (`{I} S {I}`); deriving it is the act of
producing candidate `I`s from the target, and *discharging* it is deciding
whether a candidate is real before it becomes a fuzz/formal target.

This document is the reference map. It is deliberately honest about **status** —
and the honesty was hard-won: a review of all eleven field paradigms repeatedly
found capabilities that read as "missing" from a casual scan but are in fact
**built and tested**, sometimes an entire generation of them. Two audits (below)
make the built-vs-reachable distinction precise. Read the status columns as
"reachable from the pipeline," not "exists in the tree" — they differ more than
you would expect.

## Two durable findings (read these first)

The review surfaced two systemic patterns that matter more than any single
method:

1. **Unwired code is dead — and there is a lot of it.** An import-graph
   reachability audit from the two driving surfaces (`mcp_server.py` + `cli.py`)
   found a coherent generation of tested capabilities (#2067–#2116) with **zero
   consumers**, unreachable from any tool or CLI command — including a complete
   design-level model checker. Built, tested, uninvokable. See
   [Built-but-unwired capabilities](#built-but-unwired-capabilities). Before
   assuming a derivation method is missing, **check the tool surface** — it may
   already be in `logic/` or `modelcheck/`, just unregistered. Tracked by the
   epic #3367, whose acceptance makes the audit a re-runnable regression guard.

2. **Resource-mapped artifacts are live, but sometimes un-enforced.** A
   complementary artifact audit found that **92 of 93** phase artifacts are
   registered in the `audit://` resource map — the agent reads them on demand, so
   *none are dead output*. But "available to the agent" is weaker than a checked
   producer→consumer contract: for artifacts a downstream phase genuinely depends
   on, resource-pull leaves the hand-off to agent discretion. The fix is
   selective enforced wiring (`phase_inputs` + a `doctor` id-join) for the
   genuine dependencies only — not reflexive coupling. See
   [Un-enforced hand-offs](#un-enforced-hand-offs) (#3368–#3370).

The asymmetry is the lesson: **unwired *module* = dead** (nothing can invoke it);
**resource-mapped *artifact* = live** (the agent invokes it). Applying the first
test to artifacts is a category error the review made and corrected.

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
| Monotonicity | `monotonicity.py` (#3101) | per-var `const ⊑ {non-dec, non-inc} ⊑ ⊤` over the *transition* | ⚠️ built, **unwired** (#3367) |

Two filters/miners share the same module:

- **Houdini** (`houdini.py`, #3093) — the inductiveness filter over the candidate
  pool. Given the abstract post-image of a transition, splits candidates into
  **proven** (drop from harness), **refuted** (a p6 lead, never a finding — an
  over-approximating domain cannot witness a concrete violation) and **unknown**
  (the fuzz queue). Runs its check in the **interval** domain today; certifying
  relational candidates needs zone/karr as the transition abstraction (#3356).
- **Dynamic mining** (`invariant_synth.py`, #3083) — Daikon-style mining of
  conservation/ordering/bounds/monotonicity over *observed* states. Every seed is
  `verified: False`; the `_MIN_DISTINCT_STATES` guard refuses to mine a
  degenerate sample set. Sample source today is the Foundry fuzz lane only
  (`samples_from_forge_json` / `samples_from_decoded_logs`) — mainnet/fork traces
  are the gap (#3353/#3354).

Two SMT-backed reasoners in `logic/` are **built but unwired** (#3367) and
directly relevant here: `reachability.py` (#2096, CHC unreachability via z3
Fixedpoint — reused by #3363) and `storage_slots.py` (#2097, packing-aware
slot-aliasing as z3 constraints — reused by #3352).

## The 11 derivation paradigms, mapped

Status is **Exists** (produces checkable candidates today), **Partial** (raw
material computed but not lowered, only one sub-method, or built-but-unwired), or
**Gap**. Corrected against the session's audits — several rows are more built
than a first pass suggested.

| Paradigm | Status | Where | Open |
|---|---|---|---|
| **A1 Dynamic mining** (Daikon / Trace2Inv / statistical delta) | **Partial** — miner + Houdini + guard built; only fuzz-lane samples | `invariant_synth` (#3083) | #3353, #3354 |
| **A2 Abstract interpretation** | **Exists** — sign/interval/zone/karr; monotonicity built-unwired | `logic/absint/` | #3351 (octagon) |
| **A3 SMT / inductive** (Houdini, CEGAR, Craig, ICE) | **Partial** — Houdini + z3 discharge + halmos/smtcheck/certora built; filter under-powered by interval domain; no generator | `houdini`, `invariant_discharge`, `halmos_harness`, `certora_spec` | #3356 (filter), #3357 (ICE) |
| **A4 Neuro-symbolic** (neural generate + symbolic prune) | **Is the architecture** — agent generates, discharge/halmos/certora prune; PoC contract = co-generation | whole pipeline | — |
| **A5 Spec / grammar mining** | **Exists** | `state_machine_analysis`, `erc_compliance`, `invariant_library` | — |
| **B1 Differential & metamorphic** | **Exists** (see B3 for the relation set) | `differential_harness`, `metamorphic`, `fork_delta`, `vm_semantic_diff` | — |
| **B2 Separation logic / memory-shape** | **Partial** — the EVM reduction (symbolic slot-aliasing) exists in `storage_slots` (#2097), unwired | `storage_slots`, `storage_layout_viz`, `proxy_scan` | #3352 (wire + extend) |
| **B3 Algebraic / group-theoretic** | **Partial** — ≈ B1 metamorphic; **1 of 3 relations built** (split-equivalence) | `metamorphic` (#3303), `invariant_library` | #3358 (commutativity), #3359 (idempotence) |
| **B4 Slicing / dependency cone** | **Partial** — forward taint only; no backward slice | `taint`, `taint_datalog` | #3360 (backward slice), #3361 (taint-guided) |
| **B5 Temporal / LTL-CTL** | **Partial** — a full design-level model checker is built (#2081–#2108) but **unwired**; code-level lowering separate | `modelcheck/` (Quint/TLA⁺/Apalache) | #3362 (wire), #3363 (CTL reach), #3355 (design↔code) |
| **B6 Compositional / assume-guarantee** | **Exists** — the ledger is paired into `(component, assume, guarantee)` triples (#3364), discharged on internal callees and surfaced as residual trust assumptions on external ones; a callee guarantee is the cross-call transition model for `invariant_discharge` and Houdini (#3365); the bridge interface is an A-G pair (#3366). Non-circular by design | `logic/assume_guarantee`, `interface_contracts`, `bridge_contracts`, `houdini`, `invariant_discharge` | circular rely-guarantee (out of scope, see below) |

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
  reduction is a symbolic slot-address non-aliasing analysis (#3352, building on
  `storage_slots` #2097), not a separation-logic engine.

### The A-G unlock (B6) — why #3365 matters beyond its paradigm

Every sound method above hits the same wall at the **opaque external call**:
`invariant_discharge` abstracts it as a fresh real, Houdini has no transition for
it, ICE (#3357) is restricted to the closed fragment, the model checker uses a
generic adversary. Assume-guarantee is the shared fix — reason about a call
through the callee's **guarantee**, discharged on an internal callee or surfaced
as a residual trust assumption for an external one. That is the
highest-leverage cross-cutting item in the review, and it is built:

- **The representation** (#3364) is `logic/assume_guarantee.py`:
  `(component, assume, guarantee)` triples populated from
  `return_value_assumptions`, the `assumption_liveness` ledger,
  `boundary_analysis` and `token_compatibility_matrix` — the assume side is
  verbatim what each producer already recorded, so nothing is re-detected. The
  `interface_contracts` tool resolves each callee against the audited tree,
  discharges the checkable fragment on an internal one (a callee that can
  return `false` under an unchecked-return caller is a finding), and routes
  everything else to a **residual trust assumption** that reaches the p8
  report. There is no path from "could not decide" to "discharged".
- **The transition model** (#3365) is the machine-readable half.
  `houdini.guarantee_transition` replaces the sound-but-useless
  `opaque_call_transition` (forget the whole store, since a callee may reenter
  and write anything): cells the callee guarantees not to move survive the
  call, and a guaranteed bound lands as a real interval. A candidate that
  survives only through a guarantee is `proven-under-assumption`, never
  `proven`, and carries the assumptions it depended on — attributed by
  measurement, re-checking each survivor with the guarantee stripped. Remove
  the contract and the result degrades back to `unknown`. The same substitution
  runs inside `invariant_discharge`'s z3 abstraction, where a bound replaces
  the fresh real and a `contingent` candidate becomes `assumption-entailed`
  (explicitly *not* `tautology`: it is a real property established by an
  undischarged trust assumption, so it stays out of the degenerate bucket).
- **The cross-chain case** (#3366) is `bridge_contracts`: the destination
  assumes a packet field exactly when it does not re-check it, the source
  guarantees it exactly when it validates it, and a field that is neither is
  the mismatch. Confirmed mismatches go to the two-instance harness (#3321) as
  named adversary sequences; a gap on an out-of-scope counterparty chain is a
  residual cross-chain trust assumption rather than a finding nobody can act
  on.

**Circular rely-guarantee stays out of scope.** The EVM external-call boundary
is directional, so the non-circular "caller under callee-guarantee" contract is
the whole valuable form. Mutual assumption discharge is the heavyweight half and
buys nothing the directional form does not.

## The generic-derivation ceiling

`invariant_families.py` records the empirical limit, and it governs where
effort is worth spending:

- Shape-keyed (`invariant_library`): 25 invariants across 102 targets, 3
  non-trivial, **79% of targets get zero**.
- Structural families: closed set of three; consequence-bucket analysis caps
  coverage at **~12% of all bugs**, "however many families are written".
- Discipline (#3304): **no new family ships without a measured false-positive
  rate first** — `fam-no-residual-allowance` fired on 73% of the corpus before
  it was narrowed. The metamorphic relations (#3358/#3359) inherit this gate.

The lesson: adding more *generic* families does not move the needle. Net-new
coverage comes from **target-specific** derivation (p2 state machines / policies,
B5) and **execution-grounded** derivation (dynamic mining from real traces, A1) —
both above or outside the generic ceiling.

## Built-but-unwired capabilities

An import-graph reachability audit (rerun via
`scratchpad/reach.py`-style analysis; see #3367 for the standing guard) found the
#2067–#2116 generation implemented and tested but with **zero consumers**,
unreachable from the tool surface. Tracked by the epic **#3367**. The
derivation-relevant ones:

- **`modelcheck/` track** (#2081–#2108) — a complete design-level model checker:
  LTL property library (`properties.py`: funds-recoverable / no-permanent-lock /
  no-deadlock), automatic TLA⁺/Alloy extraction from p2 artifacts with an
  adversary (`model_extract.py`), Quint/Apalache/TLC runner, counterexample→PoC,
  model-verified invariant seeds. Wiring: **#3362**.
- **`logic/reachability.py`** (#2096) — CHC unreachability proofs (z3 Fixedpoint),
  witness or proof. Reused by **#3363** (CTL `AG(EF exit)`).
- **`logic/storage_slots.py`** (#2097) — packing-aware slot-aliasing as z3
  constraints. Reused by **#3352**.
- **`logic/absint/monotonicity.py`** (#3101) — transition-monotonicity domain.
- Plus the broader declarative/optimization layer (`solql`, `negative_space`,
  `privilege`, `pareto`, `mitigation`, `monitor_placement`, `review_allocation`,
  `equivalence`) and the monitor-lowering track (`monitor_compile`,
  `invariant_monitor`, `exploit_monitor`) and `concolic` / `autofix` — all in
  #3367.

## Un-enforced hand-offs

The artifact audit confirmed **no dead JSON output** (92/93 artifacts are in the
`audit://` resource map; the one miss is reference data). What remains is
*enforcement*: a handful of artifacts a downstream phase depends on are read only
at agent discretion, not by a checked contract. Selective wiring (dependencies
only — informational artifacts stay resource-pull):

- **#3368** — route `message-lifecycle` / `config-interactions` /
  `oapp-integration-misuse` / `lifecycle-review` into the p4 lane briefing
  (extends #3316–#3319).
- **#3369** — gate the p5 invariant harness on the `invariant-discharge` verdict
  (stop fuzzing discharged tautologies; `invariant_harness.py:1416` is the
  recorded symptom).
- **#3370** — route finding-bearing artifacts (`two-instance-harness` violations,
  `value-flow-completeness` missing-mechanism entries) into the finding stream.

## Open work

Grouped by thread. Reframed issues (⟳) build on an existing unwired module rather
than starting fresh.

| Issue | Item | Thread |
|---|---|---|
| [#3351](https://github.com/KrasForge/audit-core/issues/3351) | Octagon domain (sum-bounds via zone-doubling) | A2 |
| [#3352](https://github.com/KrasForge/audit-core/issues/3352) ⟳ | Slot-aliasing — wire + extend `storage_slots` (#2097) | B2 |
| [#3353](https://github.com/KrasForge/audit-core/issues/3353) | Fork-history mining (Trace2Inv) | A1 |
| [#3354](https://github.com/KrasForge/audit-core/issues/3354) | Block-delta mining (statistical delta) | A1 |
| [#3355](https://github.com/KrasForge/audit-core/issues/3355) ⟳ | Design↔code temporal lowering — reuse `properties.py` | B5 |
| [#3356](https://github.com/KrasForge/audit-core/issues/3356) | Relational domain as Houdini's transition abstraction | A3 |
| [#3357](https://github.com/KrasForge/audit-core/issues/3357) | ICE inductive synthesis (seeded from traces) | A3 |
| [#3358](https://github.com/KrasForge/audit-core/issues/3358) | Metamorphic: order-independence (commutativity) | B3 |
| [#3359](https://github.com/KrasForge/audit-core/issues/3359) | Metamorphic: replay-idempotence (idempotence) | B3 |
| [#3360](https://github.com/KrasForge/audit-core/issues/3360) | Backward slice / dependency cone (variable-pack supplier) | B4 |
| [#3361](https://github.com/KrasForge/audit-core/issues/3361) | Taint-guided constraint mining | B4 |
| [#3362](https://github.com/KrasForge/audit-core/issues/3362) | Wire the model-checking track | B5 |
| [#3363](https://github.com/KrasForge/audit-core/issues/3363) ⟳ | CTL `AG(EF exit)` — reuse `reachability` (#2096) | B5 |
| [#3367](https://github.com/KrasForge/audit-core/issues/3367) | Epic: wire the #2067–#2116 generation + regression guard | unwired |
| [#3368](https://github.com/KrasForge/audit-core/issues/3368) | Route lifecycle/composition artifacts into the lane briefing | wiring |
| [#3369](https://github.com/KrasForge/audit-core/issues/3369) | Gate the invariant harness on the discharge verdict | wiring |
| [#3370](https://github.com/KrasForge/audit-core/issues/3370) | Route finding-bearing artifacts into the finding stream | wiring |

**Highest net-new coverage, in order:** **B5** (#3362 — a whole model checker one
wiring away, above the generic ceiling), **A1 fork-history** (#3353 —
execution-grounded, infra present, and ICE's positive-trace supplier), and the
**relational Houdini** cheap win (#3356 — no new algorithm, strengthens the
filter for the whole accounting class). The **A-G cross-call unlock** that used
to head this list has landed (#3364/#3365/#3366); what it leaves open is
*supply*, not machinery — a call only leaves the opaque-call ceiling when its
callee has a contract, so the guarantee inventory is now the limiting factor.
