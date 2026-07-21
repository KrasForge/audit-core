"""Declarative logic-programming substrate for audit-core (#1984, #1985).

A small, dependency-free Datalog engine the phases can use to express relational
reasoning — bug-taxonomy → invariant derivation (#1986), cross-phase correlation
(#1987), inter-procedural taint (#1988), negative-space rules (#1990) — as
editable *rules* over *facts* rather than imperative control flow, with
why-provenance (#1989) for every derived conclusion.

Nothing here depends on an external binary or a third-party package, so it ships
under the framework's graceful-degradation contract (unlike an optional Souffle /
clingo backend, which could be added later for a high-volume dataflow case).
"""

from __future__ import annotations

from audit_core.logic.datalog import (
    Atom,
    Datalog,
    DatalogError,
    Derivation,
    Literal,
    Model,
    Rule,
    Var,
    parse_program,
    solve,
)

__all__ = [
    "Atom",
    "Datalog",
    "DatalogError",
    "Derivation",
    "Literal",
    "Model",
    "Rule",
    "Var",
    "parse_program",
    "solve",
]
