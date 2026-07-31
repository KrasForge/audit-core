# ADR-006 — Semantics-oriented layer (sound analysis: abstract interpretation, typed IR, model checking)

Status: **Accepted** · Relates to: #2099 (epic), #2100–#2116 (children), #2109/#2113 (incremental seam)

## Context

Every detector audit-core ships is **precision-oriented**: heuristic, tuned for
low false positives, and by construction able to *miss*. "Here are N suspicious
sites" never says anything about the sites it did not flag. This track adds the
**soundness-oriented** complement, with analyses that *over-approximate* and can
therefore prove *absence* of a bug class, turning "N suspicious sites" into "these
M sites are provably safe; the rest is the manual queue." It is the sibling of the
functional-core (ADR-002), Rust-kernel (ADR-003), and language-oriented (ADR-004)
tracks, and it addresses, from the *analysis* side, the fact-soundness ceiling
ADR-004 explicitly parks.

Three paradigms over-approximate, plus two runtime/witness extensions that thread
off them rather than adding a fourth:

- **F. Abstract interpretation** — a fixpoint over abstract domains → sound
  arithmetic/bounds analysis and *synthesized* invariants.
- **G. A typed IR over SlithIR** — linear (conservation), effect (CEI/reentrancy),
  and refinement (value invariants) type layers on one substrate.
- **H. Temporal logic / model checking** — the protocol as an adversarial
  transition system across transaction interleavings — the altitude no code-level
  tool reaches.
- **I. Runtime monitoring (CEP)** — the *online* face of H: a temporal property
  either model-checked offline (H2) or synthesized into a runtime monitor.
- **J. Symbolic witness-finding** — the solver *dual* of G4: the same z3, solving
  for a triggering witness instead of proving absence, at the p5→p6 PoC bridge.

## What landed

### F — Abstract interpretation (`logic/absint/`)

| # | Piece |
|---|---|
| #2100 | **F1**: the pure-Python AI engine core — a CFG fixpoint with a widening operator over pluggable abstract domains (`engine.py`, `sign.py`). |
| #2103 | **F2**: `interval_scan` — a sound wrapped-interval domain with checked add/sub/mul and `prove_no_overflow`; upgrades the `arithmetic_scan` heuristic to a proof for the sites it covers (`absint/interval.py`). |
| #2104 | **F3**: `invariant_synthesis` — a relational-domain synthesizer that mines conservation / ordering / bound / monotonicity invariants from reachable-state samples, emitted as seeds for `derive_invariants` / SpecIR / p5 (`absint/invariant_synth.py`). |

### G — Typed IR: linear / effect / refinement

| # | Piece |
|---|---|
| #2101 | **G1**: the typed-IR substrate over SlithIR — `Effect` / `ResourceOp` / `Refinement` layers on one `TypedFunction` (`logic/typed_ir.py`). |
| #2105 | **G2**: `conservation_scan` — a linear/affine asset-conservation checker (p3/p4). |
| #2106 | **G3**: `effect_scan` — an effect-ordered CEI / reentrancy checker: reentrancy as a *typing rule* (extcall-before-write), not a pattern (p3). |
| #2107 | **G4**: `refinement_check` — refinement types discharged by **interval reasoning** for the linear fragment (reusing F2), falling to **z3** (#2014) otherwise, degrading with a reason when z3 is absent (`logic/refinement.py`). |

### H — Temporal / model checking (`modelcheck/`)

| # | Piece |
|---|---|
| #2102 | **H1**: `model_extract` — a protocol → TLA⁺ / Alloy transition-system model with a parameterized **adversary** (oracle move, flash loan, injection) baked into `Next`. |
| #2108 | **H2**: `model_check` — a temporal-property library (safety / liveness / pause-reachability / ordering) + a checker runner through the one degradation seam (TLC / Apalache / Quint), turning each counterexample into a structured p6 exploit scenario. |

### I — Runtime monitoring (CEP) — the runtime face of H

| # | Piece |
|---|---|
| #2110 | **I1**: the monitoring DSL / event-pattern IR — a CEP algebra (sequence / window / correlation / aggregate) over typed on-chain events, with a pure-Python parser (`monitor_dsl.py`). |
| #2114 | **I2**: `monitor_compile` — lowers a pattern to a Forta / Defender / Tenderly config; multi-event patterns emit a stateful-handler skeleton; generating never needs credentials (`monitor_compile.py`). |
| #2115 | **I3**: invariant → runtime-monitor lowering — a p2 / F3 / G4 invariant `P` becomes a per-block monitor firing on `¬P`, with provenance (`invariant_monitor.py`). |
| #2116 | **I4**: exploit-scenario → detection-pattern lowering — a p6 PoC / H2 counterexample sequence becomes a correlated CEP pattern watching the attack's signature (`exploit_monitor.py`). |

### J — Symbolic witness-finding — the solver dual of G4, at the p5→p6 bridge

| # | Piece |
|---|---|
| #2111 | **J1**: directed symbolic PoC-input synthesis — asserts `!bug_condition` in a Halmos `check_`, so the counterexample *is* the triggering calldata; seeds the p6 scaffold (`symbolic_poc.py`). |
| #2112 | **J2**: concolic coverage extension — on a coverage plateau, solves each blocking branch's constraint (pure-Python interval fragment, else halmos/hevm) and injects the witness as a fuzz seed (`concolic.py`). |

### Cross-layer incremental seam (shared with ADR-004's D-track)

| # | Piece |
|---|---|
| #2109 | **D4**: the re-audit seam — source diff → invalidated facts (#2057) → invalidated derivations (#2077) → finding delta; the sound passes re-derive through the same seam (`reaudit_seam.py`). |
| #2113 | **D5**: the incremental ≡ from-scratch equivalence gate — proves the incremental delta equals a full recompute, set-for-set, over a corpus of diffs (`reaudit_equivalence.py`). |

## Design contract

- **Host language stays Python.** Engine cores are pure-Python and
  reproducible-by-default (the `logic/datalog.py` model); heavy solvers (Apron/ELINA,
  z3, TLC/Apalache, Halmos/hevm) are **optional accelerators** behind graceful
  degradation, gated so results never depend on which optional engine is installed.
- **Soundness is bounded by the IR** — the same SlithIR ceiling as SolQL (inline
  assembly, dynamic dispatch); each pass is honest about proven vs. heuristic per
  site, classifying `proven-safe / violable / unknown` — the `unknown` set *is* the
  manual-review queue.
- **Additive to the LLM-judgment layers, not a replacement** — the same boundary
  ADR-001 draws.
- **Bidirectional with the pipeline.** F3-synthesized and G4-checked invariants feed
  the same p2 invariant list / p5 harness that ADR-004's `SpecIR` lowers; H
  counterexamples become p6 scenarios; the I-group lowers p2 invariants and p6/H
  scenarios into p10 monitors — every produced object cites the property it came
  from.

## Consequences

audit-core gains its first soundness story: arithmetic/bounds and CEI ordering
become *provable* for the sites the IR covers, invariants are *synthesized* rather
than only asserted, design-level bugs are *model-checked* across adversarial
interleavings, the audited properties become *runtime monitors*, and a suspected
finding gets its triggering input *solved for* — while a machine with none of the
optional engines keeps producing every artifact and simply records what it could
not discharge. The `unknown` residue is a smaller, sharper manual queue than
"every suspicious site."
