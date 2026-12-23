# The semantics-oriented (sound-analysis) layer

Status: **shipped** (#2099, children #2100-#2116). Design rationale: [ADR-006](adr-006-semantics-oriented-layer.md).

Every detector audit-core ships is **precision-oriented**: heuristic, low in false
positives, and by construction able to *miss*. This layer is the
**soundness-oriented** complement. Its analyses *over-approximate* and can prove
the *absence* of a bug class, so a run reports "these sites are provably safe, and
the rest is the manual queue" instead of only "here are N suspicious sites". Each
pass classifies every site it covers as proven-safe / violable / unknown, and
the `unknown` residue *is* a smaller, sharper manual queue.

## The pieces

| Module | Track | Role |
|---|---|---|
| `logic/absint/engine.py`, `sign.py` | F1 | The abstract-interpretation engine core: a CFG fixpoint with widening over pluggable abstract domains. |
| `logic/absint/interval.py` | F2 | A sound wrapped-interval domain with checked arithmetic + `prove_no_overflow`. `arithmetic_scan`'s heuristic becomes a proof for the sites it covers. |
| `logic/absint/invariant_synth.py` | F3 | Mines conservation / ordering / bound / monotonicity invariants from reachable-state samples, plus n-ary affine equalities, non-numeric (bool/address) relations, conditional `p ==> q` invariants and per-function pre/post/delta relations, over derived terms (`sum(ledger)`, clock differences) as well as raw cells. Confidence is graded by the supporting distinct-state count and implied candidates are suppressed (#3384-#3389). `run_invariant_derivation(..., state_samples=…)` folds them in as `derive_invariants` candidates (#3079). |
| `logic/typed_ir.py` | G1 | The typed-IR substrate over SlithIR: effect / linear / refinement layers on one `TypedFunction`. |
| `phases/p3_automated_triage/conservation_scan.py` | G2 | Linear/affine asset-conservation checking. |
| `phases/p3_automated_triage/effect_scan.py` | G3 | Reentrancy as a *typing rule* (extcall-before-write), not a pattern. |
| `logic/refinement.py` | G4 | Refinement types discharged by interval reasoning (F2), falling to z3 (#2014), degrading with a reason when z3 is absent. |
| `modelcheck/model_extract.py` | H1 | Protocol maps to a TLA⁺ / Alloy transition-system model with a parameterized adversary in `Next`. |
| `modelcheck/model_check.py` | H2 | Temporal-property library + checker runner (TLC / Apalache / Quint), counterexample becomes a structured p6 scenario. |
| `modelcheck/ctl.py` | H3 | `AG(EF exit)` reachability over the extracted state machine, via the `logic/reachability.py` least fixed point. Fairness-independent and keyless, so the permanent-lock question is answered with no checker installed (#3363). |
| `phases/p2_threat_modeling/design_model_check.py` | H0 | The p2 entrypoint that makes H1 to H3 reachable: builds the model from the p2/p1 artefacts, writes the specs, runs the checker, and routes counterexamples to p6 and held invariants to p5 (#3362). |
| `phases/p5_dynamic_analysis/temporal_invariants.py` | H4 | Lowers the H2 design-level properties onto the code (ground assertion / handler-maintained aggregate / review), reusing the H2 vocabulary rather than a second temporal language (#3355). |
| `monitor_dsl.py` | I1 | The CEP event-pattern IR (sequence / window / correlation / aggregate) + a pure-Python parser. |
| `monitor_compile.py` | I2 | Lowers a pattern to a Forta / Defender / Tenderly config, under graceful degradation. |
| `invariant_monitor.py` | I3 | Lowers a p2 / F3 / G4 invariant `P` to a per-block monitor firing on `¬P`. |
| `exploit_monitor.py` | I4 | Lowers a p6 PoC / H2 counterexample sequence to a correlated CEP detection pattern. |
| `symbolic_poc.py` | J1 | Finds the input that triggers a suspected bug. A promoted finding states its `bugCondition`, Halmos searches for the call that reaches it, and `forge` replays that call before `exploit_prep` puts it in the scaffold. |
| `concolic.py` | J2 | Concolic coverage extension: on a plateau, solves each blocking branch (interval fragment, else halmos/hevm) into a fuzz seed. |
| `reaudit_seam.py` | D4 | The incremental re-audit seam: diff, then invalidated facts, then invalidated derivations, then finding delta. The sound passes re-derive through it. |
| `reaudit_equivalence.py` | D5 | The reproducibility gate: the incremental delta equals a from-scratch recompute, set-for-set. |

## How it wires into the pipeline

The layer is a member of the pipeline, not a side tool, and the flow is
bidirectional:

- **F/G feeds p3/p4**: `interval_scan` (F2), `conservation_scan` (G2), `effect_scan`
  (G3), and `refinement_check` (G4) are sound passes whose `proven-safe` verdicts
  shrink the triage/review queue.
- **F3/G4 feeds p2/p5**: synthesized and refinement-checked invariants fold into
  `derive_invariants` through its seed seam. `run_invariant_derivation(...,
  state_samples=…, seeds=…)` ranks them beside the Datalog candidates, each
  citing the pass that produced it, and never as `machineCheckable` (a
  synthesized predicate is over analysis variables, not Solidity). **Planned:**
  the CLI/MCP `derive_invariants` entry points do not pass samples or seeds yet,
  so an out-of-the-box run still derives from the syntactic path alone. The seam
  is reachable from the library API only (#3079).
- **H2/J1 feeds p6**: a model-check counterexample or a solved symbolic witness becomes
  a runnable PoC scaffold. Wired at last (#3362): `exploit_prep` reads the
  `pocSeeds` block of `design-model-check.json` and ingests each as a candidate.
- **H feeds p5**: a held design-level property becomes a `model-verified` seed, and
  H4 lowers the property set onto the code so `consolidate_invariants` and
  `invariant_suite` can act on it (#3355). A property that holds in the model and
  fails on the code is the finding the loop exists to produce.
- **I-group feeds p10**: p2 invariants (I3) and p6/H exploit scenarios (I4) lower to
  compiled runtime monitors. The audited property becomes the production watcher.

## Design contract (held across the layer)

- **Pure-Python cores, optional accelerators.** Apron/ELINA, z3, TLC/Apalache and
  Halmos/hevm are optional binaries behind graceful degradation. The pure-Python
  path is the reproducible default, and no result depends on which engine is
  installed.
- **Honest per-site.** Every pass reports proven vs. heuristic per site. A
  property it cannot discharge (a quantifier, a non-interval predicate with no
  z3, inline assembly) degrades with a recorded reason rather than a false
  "safe".
- **Provenance travels.** A synthesized invariant, a lowered monitor and a solved
  PoC each cite the property, finding or counterexample they came from.
- **Incremental is proven-equivalent.** The re-audit seam (D4) re-derives sound
  and heuristic detectors uniformly, and the D5 gate proves the incremental
  result equals a full recompute, so incremental can be the PR default.

See [ADR-006](adr-006-semantics-oriented-layer.md) for the full rationale and the
per-child breakdown, and [the logic layer](logic-layer.md) / [ADR-004] for the
language-oriented sibling this track complements.

[ADR-004]: adr-004-language-oriented-layer.md
