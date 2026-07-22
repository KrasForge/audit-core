# ADR-001 — Datalog engine choice for the logic-programming layer

Status: **Accepted** · Relates to: #1984 (epic), #1985 (engine), #1997 (wave 2, #2019)

## Context

audit-core's Phase-3 detectors and several cross-phase producers are, structurally,
**relational reasoning** over facts extracted from source — missing-guard checks,
cross-function correlation, taint reachability, negation-as-failure. That reasoning
was hand-rolled in Python (dynamic per-site regexes, `_call_chain`,
`_contract_clear_sets`, `_has_existence_guard`). The logic-programming layer (#1984)
replaces the *reasoning* with declarative **Datalog rules** over extracted facts,
which raised the question: **which Datalog engine?**

Four candidates, judged against audit-core's actual constraints.

## Constraints (what actually matters here)

1. **Minimal dependency surface.** The base install is a single dependency (`mcp`);
   every external analysis tool (Slither, Halmos, forge, solc) is *optional* and the
   framework no-ops with a `skippedReason` when a binary is absent ("graceful
   degradation is the contract").
2. **Why-provenance is first-class.** Every derived conclusion must carry the facts +
   rule that produced it (#1989) — an audit deliverable has to explain *why*.
3. **Reproducibility.** Two auditors on the same commit must get the same findings.
   Results must **not** depend on which optional engine happens to be installed.
4. **Fact volumes are tiny.** Dozens of contracts, hundreds–thousands of facts, dozens
   of rules — engine throughput is not a bottleneck.

## Options

| Engine | Pure-Python? | Maintained? | Verdict |
|---|---|---|---|
| **Hand-rolled pure-Python** (chosen) | ✅ | ✅ (ours) | Zero deps, exact feature subset (stratified negation + provenance), ships under the degradation contract |
| **pyDatalog** | ✅ | ✗ effectively abandoned | Awkward operator-overloading API, no proof-tree provenance, dependency-longevity risk |
| **Soufflé** | ✗ C++ compiler binary | ✅ | Fast, industrial (Doop); a *binary*, so it can only be an **optional accelerator**, never mandatory |
| **clingo (ASP)** | ✗ compiled wheel | ✅ | Powerful, but ASP semantics; a **new capability** (search/optimization), not a Datalog adapter |
| **z3 Fixedpoint (μZ/Spacer)** | ✗ compiled wheel | ✅ | Symbolic/CHC; **overlaps the existing formal lane** (SMTChecker/Halmos/Certora) |

## Decision

- **Default = the hand-rolled pure-Python engine** (`src/audit_core/logic/datalog.py`,
  #1985). It is ~400 LOC, dependency-free, does exactly the needed subset (facts, Horn
  rules, stratified negation, semi-naive fixpoint, safety checks, comparison builtins,
  why-provenance), and satisfies constraints 1–3. For an audit tool a small, auditable,
  reproducible engine with no supply-chain surface is a feature, not a compromise.
- **Soufflé is an optional accelerator only** (#2009, delivered): keep the `.dl` rules as
  the single source of truth, run Soufflé when the binary is present, fall back to the
  pure-Python engine when it is not. Landed as `src/audit_core/logic/souffle.py` —
  `solve_datalog(..., backend="auto"|"python"|"souffle")` translates a ruleset + facts to
  a Soufflé program (`emit_souffle`) and runs the binary when available, otherwise the
  in-tree engine, so results never depend on which backend is installed (constraint 3).
  The `souffle` binary is not installed in this environment (egress-blocked), so CI
  exercises the fallback path and the translation is unit-tested directly; the equivalence
  harness runs wherever the binary is present. Justified only if a high-volume case (taint
  over a real IR, graph-analysis) actually demands it.
- **clingo and z3 are new capabilities, not backends.** clingo/ASP for optimal
  exploit-chain / economic-path / attack-tree **search + optimization** (#2011–#2013);
  z3 Fixedpoint narrowly for **discharging derived invariants** (#2014). They are
  gated behind graceful degradation and pursued on demand — z3 in particular overlaps
  what the p5 formal lane already covers.

## Consequences

- The logic layer ships with **no new mandatory dependency** and full provenance.
- Rules are portable: a future Soufflé backend runs the same `.dl` files.
- We own ~400 LOC of engine — accepted, because it buys the three constraints above.
- Non-goal: logic programming does **not** replace the LLM reasoning layer (severity,
  economic viability, spec-conformance, report writing) — it is additive to the
  relational subset.
