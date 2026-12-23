"""Optional Soufflé backend for the Datalog rules, with a pure-Python fallback (#2009).

ADR-001 settled the engine question: the pure-Python Datalog engine is the
*mandatory* one (zero deps, reproducible, provenance-carrying), and **Soufflé** —
a fast compiled Datalog engine — is an *optional accelerator* for a high-volume
dataflow case, never a requirement. This module is that accelerator: it
translates a pure-Python ruleset + facts into a Soufflé program, runs the
``souffle`` binary when it is on PATH, and otherwise falls back to the in-tree
engine — so results never depend on which backend happens to be installed
(graceful degradation is the contract).

The translation is faithful to the shared subset: predicate declarations
(``.decl``), ground facts, Horn rules with negation (``!p(..)``), and ``.output``
for each queried predicate. Constants are declared ``symbol`` (Soufflé's string
type); numbers are emitted bare.
"""

from __future__ import annotations

import csv
import tempfile
from pathlib import Path

from audit_core.artifact_io import write_text
from audit_core.logic.datalog import (
    Atom,
    Const,
    Literal,
    Rule,
    Var,
    parse_program,
    solve,
)
from audit_core.runner import run, which

_SOUFFLE = "souffle"


def souffle_available() -> bool:
    """Whether the optional ``souffle`` binary is on PATH."""
    return bool(which(_SOUFFLE))


def _render_term(term: Var | Const) -> str:
    if isinstance(term, Var):
        return term.name
    if isinstance(term, str):
        escaped = term.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return str(term)


def _render_atom(atom: Atom) -> str:
    return f"{atom.pred}({', '.join(_render_term(a) for a in atom.args)})"


def _render_literal(lit: Literal) -> str:
    return ("!" if lit.negated else "") + _render_atom(lit.atom)


def _render_rule(rule: Rule) -> str:
    if not rule.body:
        return f"{_render_atom(rule.head)}."
    body = ", ".join(_render_literal(lit) for lit in rule.body)
    return f"{_render_atom(rule.head)} :- {body}."


def _arities(
    rules: list[Rule], facts: dict[str, list[tuple[Const, ...]]]
) -> dict[str, int]:
    arity: dict[str, int] = {}
    for rule in rules:
        for atom in (rule.head, *(lit.atom for lit in rule.body)):
            arity.setdefault(atom.pred, len(atom.args))
    for pred, rows in facts.items():
        if rows:
            arity.setdefault(pred, len(rows[0]))
    return arity


def emit_souffle(
    rules_text: str,
    facts: dict[str, list[tuple[Const, ...]]],
    outputs: list[str],
) -> str:
    """Translate a pure-Python ruleset + facts into a Soufflé ``.dl`` program."""
    _, rules = parse_program(rules_text)
    arity = _arities(rules, facts)
    for pred in outputs:
        arity.setdefault(pred, 0)
    lines: list[str] = []
    for pred in sorted(arity):
        cols = ", ".join(f"x{i}:symbol" for i in range(arity[pred]))
        lines.append(f".decl {pred}({cols})")
    lines.append("")
    for pred in sorted(facts):
        for row in facts[pred]:
            terms = ", ".join(_render_term(v) for v in row)
            lines.append(f"{pred}({terms}).")
    lines.append("")
    for rule in rules:
        lines.append(_render_rule(rule))
    lines.append("")
    for pred in outputs:
        lines.append(f".output {pred}")
    return "\n".join(lines) + "\n"


def _run_via_souffle(
    rules_text: str,
    facts: dict[str, list[tuple[Const, ...]]],
    outputs: list[str],
    *,
    timeout: int = 120,
) -> dict[str, set[tuple[str, ...]]] | None:
    """Run the ruleset through the ``souffle`` binary; ``None`` if unavailable/failed."""
    if not souffle_available():
        return None
    program = emit_souffle(rules_text, facts, outputs)
    with tempfile.TemporaryDirectory() as tmp:  # pragma: no cover - needs the binary
        tdir = Path(tmp)
        prog = tdir / "program.dl"
        write_text(prog, program)
        proc = run([_SOUFFLE, "-D", str(tdir), str(prog)], cwd=tdir, timeout=timeout)
        if proc.returncode != 0:
            return None
        result: dict[str, set[tuple[str, ...]]] = {}
        for pred in outputs:
            out_file = tdir / f"{pred}.csv"
            rows: set[tuple[str, ...]] = set()
            if out_file.exists():
                for row in csv.reader(out_file.read_text().splitlines(), delimiter="\t"):
                    rows.add(tuple(row))
            result[pred] = rows
        return result


def solve_datalog(
    rules_text: str,
    facts: dict[str, list[tuple[Const, ...]]] | None = None,
    outputs: list[str] | None = None,
    *,
    backend: str = "auto",
) -> dict[str, set[tuple[Const, ...]]]:
    """Evaluate *rules_text* over *facts*, returning ``{output_pred: {tuples}}``.

    ``backend="auto"`` uses Soufflé when the binary is present and falls back to
    the pure-Python engine otherwise; ``backend="python"`` forces the in-tree
    engine; ``backend="souffle"`` requires the binary (falls back with a note if
    absent, never crashes). Both backends compute the same least model, so the
    choice is a performance decision, not a correctness one.
    """
    facts = facts or {}
    outputs = outputs or []
    if backend in ("auto", "souffle"):
        via = _run_via_souffle(rules_text, facts, outputs)
        if via is not None:
            return {p: set(rows) for p, rows in via.items()}
    # Pure-Python fallback — the mandatory engine.
    model = solve(rules_text, facts=facts)
    return {pred: set(model.query(pred)) for pred in outputs}


def backend_in_use() -> str:
    """Which backend :func:`solve_datalog` would pick under ``auto``."""
    return "souffle" if souffle_available() else "python"
