# The logic-programming (Datalog) layer

Status: **shipped** (#1984 wave 1, #1997 wave 2). Engine choice: [ADR-001](adr-001-datalog-engine.md).

audit-core is, structurally, a fact + relational-reasoning system: `DfgFact`,
`ExternalCall`, `StorageAccess`, call-graph edges, reachability entries — Datalog
tuples expressed as dataclasses, with `static-analysis.json` acting as a fact
store. The logic layer makes that reasoning **declarative**: a phase's policy
lives in editable `.dl` rules over extracted facts, not in imperative Python
control flow, and every derived conclusion carries a machine-checkable proof.

## The pieces

| Module | Role |
|---|---|
| `logic/datalog.py` | The engine: facts, Horn rules, stratified negation, semi-naive fixpoint, safety checks, comparison built-ins, why-provenance. Pure-Python, dependency-free. |
| `logic/rules/*.dl` | The rulesets as editable data: `taint`, `correlation`, `negative_space`, `invariant_derivation`, `graph`, `statemachine`. |
| `logic/provenance.py` | Three views of a proof: `leaf_facts` (base premises), `rule_chain` (rules that fired), `proof_tree` (full nested), `explain` (human-readable). |
| `logic/fact_extraction.py` | Extract taint facts from the frontend AST (#2055) — lights up `taint.dl` with no external toolchain. |
| `logic/souffle.py` | Optional Soufflé backend (#2009): same least model, binary when present, pure-Python fallback otherwise. |
| `logic/asp/*.lp` | ASP (clingo) search/optimization programs: exploit-chain, economic-portfolio, attack-tree. |

## The three shapes it replaced

1. **Missing-guard / negation-as-failure** → `negative_space` rules (was per-site `if not _has_guard(...)`).
2. **Cross-function correlation / ordering / reachability** → `correlation` + `graph` rules (was fuzzy string-stemming joins / hand-coded Tarjan/Brandes/BFS).
3. **Taint (source→sink)** → `taint` rules (was a hand-rolled transitive-closure worklist).

## Design contract (held across the layer)

- **Engine is small, pure-Python, dependency-free** — reproducibility does not
  depend on an optional binary. Soufflé (Datalog) and clingo/z3 (new
  capabilities: search/optimization, CHC invariant discharge) are gated behind
  graceful degradation and only accelerate; the pure-Python engine is the source
  of truth.
- **Why-provenance is first-class** — every derived tuple carries the rule + the
  ground facts that produced it (#1989), threaded onto findings (#2051), so an
  audit deliverable explains *why*.
- **Rules are data** — the `.dl` files are readable and diffable; changing a
  detection policy is a rule edit, not a code change.

## Beyond Datalog

The search/optimization capabilities (optimal exploit chains, economic
portfolio, attack-tree enumeration) use **clingo/ASP**, and derived-invariant
discharge uses **z3 Fixedpoint/CHC** — both optional (`pip install
audit-core[solvers]`), both import-guarded so the base install stays
dependency-light. See ADR-001 for why these are *capabilities*, not Datalog
backends.
