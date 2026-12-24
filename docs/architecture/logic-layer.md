---
type: architecture
title: Logic layer
description: The declarative and formal parts of audit-core, from the Solidity frontend over Datalog rules and abstract interpretation to SpecIR properties, design model checking and the Logos solvers.
tags: [datalog, specir, logos, model-checking, static-analysis]
verified:
  - by: openwiki/0.11.0
    at: 2026-12-24T00:06:36.673Z
sources:
  - id: openwiki-source-0d7cf21146e76d2ca627e560
    resource: repo://src/audit_core/frontend.py
  - id: openwiki-source-0ca927e58f8c0d6679806eb6
    resource: repo://src/audit_core/invariant_monitor.py
  - id: openwiki-source-30d496e48f67dd31f3f310ff
    resource: repo://src/audit_core/logic/asp/__init__.py
  - id: openwiki-source-38748a799eb9fcc4d7ea086a
    resource: repo://src/audit_core/logic/datalog.py
  - id: openwiki-source-5570ad7af947ea4b286031c2
    resource: repo://src/audit_core/logic/equivalence.py
  - id: openwiki-source-abfbc34eb57ba7589bada372
    resource: repo://src/audit_core/logic/souffle.py
  - id: openwiki-source-79aa64f17e813690667544f0
    resource: repo://src/audit_core/logic/typed_ir.py
  - id: openwiki-source-db44d6e6d19f0a63f1f93d0a
    resource: repo://src/audit_core/logos_client.py
  - id: openwiki-source-2a45e50ab841f0666e5394e0
    resource: repo://src/audit_core/modelcheck/driver.py
  - id: openwiki-source-c59a25ebad6d8060957c80b8
    resource: repo://src/audit_core/specir_lower.py
generated: { by: "claude-code", at: "2026-12-23T21:41:46.709Z" }
---

# Logic layer

Many audit questions are about relations: which function reaches which, which mechanism is absent, which findings combine. The logic layer answers them with rules and solvers instead of nested loops. Its base needs neither an external program nor another package.

## From source to facts

`frontend.py` parses Solidity and Yul once into a typed tree of contracts, functions and state variables. It finds structure by matching braces and keeps the original offsets. It is not a compiler: name resolution and types from `solc` are outside it.

`kernel.py` is the place where a native extension could take over the parsing. Without one, everything uses the Python path.

`shape_ast.py` reduces a function to its guards, calls, reads and writes. The form is the same for Solidity and for other languages with braces, so one structural rule can serve several of them.

## Rules

`logic/datalog.py` is a small Datalog engine with stratified negation. For each result it can show the rule and the facts behind it. There is no arithmetic in rules; ranking happens in Python.

The rule files are in `logic/rules/`:

| File | Decides |
|---|---|
| `invariant_derivation.dl` | Which invariant templates fit this target |
| `correlation.dl` | Whether a raw hit is promoted in triage, and why |
| `review_lanes.dl` | Which review lanes p4 needs |
| `negative_space.dl` | Which required mechanism is missing, for example value without a way out |
| `graph.dl` | Reachability and cycles in small graphs |
| `solql_stdlib.dl` | The predicates behind `solql_query` |

"Missing" is a natural question for Datalog: no rule fires, so the mechanism is not there. The answer is only as good as the facts, so an empty fact base is undecided and not clean.

`logic/souffle.py` can run the same rules with Soufflé when it is installed. Rule packs carry golden facts and expected results, and Logos compares the engines on them.

`logic/asp/` holds programs for clingo. They search for the best combination, for example the strongest chain of exploits. Plain Datalog cannot do that. Without clingo they return a `skippedReason`.

## Value analysis

`logic/absint/` contains abstract domains such as intervals and octagons, and the fixpoint computation over a function's control flow. `interval_scan` uses it. `logic/typed_ir.py` marks each statement with its effect and with the value it moves. `effect_scan` and `conservation_scan` are built on it.

## One property, several provers

An invariant in audit-core is a term and not a string. `specir.py` defines the terms: getters, arithmetic, comparison, quantifiers and `old(...)`. `specir_lower.py` turns one term into Foundry, Halmos, SMTChecker, Certora and Scribble.

A backend that cannot express a construct skips it with a reason. An inline assertion, for example, has no quantifier. A getter that the target does not have is found while the term is checked, and does not break the build of every test in the folder.

The same terms reach production: `invariant_monitor.py` turns an invariant into the event pattern of its violation for [p10](../pipeline/phases.md#p10-monitoring).

## Model checking the design

In p2, `design_model_check` builds a transition system from the threat model, the state machines and the attack surface. It asks two questions: can a state be reached from which nothing leads on, and does an exit stay possible from every state?

`modelcheck/ctl.py` answers the exit question itself. Logos repeats it with an independent engine, and a disagreement is reported as an error in one of them. The Quint and TLA+ texts that are also written are for a reader to continue with. Nothing here runs them.

## Logos

[Logos](https://github.com/KrasForge/Logos) is a separate program for optimisation, model checking and rule comparison. audit-core states a problem as a document and reads a receipt.

- It is started as a command, not imported. The two share no Python environment.
- A receipt is used only if its digests show that it is unchanged and that it answers this very document. That catches mix-ups. It is not a signature.
- If Logos is absent, the caller records why and gives no answer. `runner-doctor` reports it as a broken installation.

It is used for the smallest set of mitigations (p2), the exploit frontier and economic portfolios, the design model and the rule comparison.
