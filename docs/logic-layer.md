# The logic-programming (Datalog) layer

Status: **shipped** (#1984 wave 1, #1997 wave 2). Engine choice: [ADR-001](adr-001-datalog-engine.md).

audit-core is structurally a fact and relational-reasoning system. `DfgFact`,
`ExternalCall`, `StorageAccess`, call-graph edges and reachability entries are
Datalog tuples expressed as dataclasses, and `static-analysis.json` acts as a
fact store. The logic layer makes that reasoning **declarative**: a phase's
policy lives in editable `.dl` rules over extracted facts rather than in
imperative Python control flow, and every derived conclusion carries a
machine-checkable proof.

## The pieces

| Module | Role |
|---|---|
| `logic/datalog.py` | The engine: facts, Horn rules, stratified negation, semi-naive fixpoint, safety checks, comparison built-ins, why-provenance. Pure-Python, dependency-free. |
| `logic/rules/*.dl` | The rulesets as editable data: `taint`, `correlation`, `negative_space`, `invariant_derivation`, `graph`, `statemachine`. |
| `logic/lint.py` | Compares each ruleset with its `// inputs:` and `// outputs:` lines, so a misspelled predicate is reported. `rule_equivalence` runs it. |
| `logic/provenance.py` | Three views of a proof: `leaf_facts` (base premises), `rule_chain` (rules that fired), `proof_tree` (full nested), `explain` (human-readable). |
| `logic/fact_extraction.py` | Read which variable derives from which out of the source, with no compiler (#2055). Supplies `taint.dl` next to Slither, or alone. |
| `logic/souffle.py` | Optional Soufflé backend (#2009): same least model, binary when present, pure-Python fallback otherwise. |
| `logic/asp/*.lp` | ASP (clingo) search/optimization programs: exploit-chain, economic-portfolio, attack-tree. |

## The three shapes it replaced

1. **Missing-guard / negation-as-failure** maps to `negative_space` rules (was per-site `if not _has_guard(...)`).
2. **Cross-function correlation / ordering / reachability** maps to `correlation` + `graph` rules (was fuzzy string-stemming joins / hand-coded Tarjan/Brandes/BFS).
3. **Taint (source to sink)** maps to `taint` rules (was a hand-rolled transitive-closure worklist).

## Design contract (held across the layer)

- **The engine is small, pure-Python and dependency-free**, so reproducibility
  does not depend on an optional binary. Soufflé (Datalog) and clingo/z3 (the new
  capabilities: search and optimization, CHC invariant discharge) are gated
  behind graceful degradation and only accelerate. The pure-Python engine is the
  source of truth.
- **Why-provenance is first-class.** Every derived tuple carries the rule and the
  ground facts that produced it (#1989), threaded onto findings (#2051), so an
  audit deliverable explains *why*.
- **Rules are data.** The `.dl` files are readable and diffable, so changing a
  detection policy is a rule edit rather than a code change.

## Beyond Datalog

The search and optimization capabilities (optimal exploit chains, economic
portfolio, attack-tree enumeration) use clingo/ASP, and derived-invariant
discharge uses z3 Fixedpoint/CHC. Both are optional (`pip install
audit-core[solvers]`) and both are import-guarded, so the base install stays
dependency-light. See ADR-001 for why these are *capabilities* rather than
Datalog backends.
