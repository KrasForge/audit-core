"""Optional Soufflé backend for the Datalog rules, with a pure-Python fallback (#2009).

ADR-001 settled the engine question: the pure-Python Datalog engine is the
*mandatory* one (zero deps, reproducible, provenance-carrying), and **Soufflé** —
a fast compiled Datalog engine — is an *optional accelerator* for a high-volume
dataflow case, never a requirement. Logos runs it (translation, sandbox and pinned version live
there); without Logos or without its Soufflé this falls back to the in-tree engine,
so results never depend on what happens to be installed.
"""

from __future__ import annotations

from audit_core.logic import logos
from audit_core.logic.datalog import Const, solve


def souffle_available() -> bool:
    """Whether Logos is installed together with its Soufflé."""
    return logos.souffle_available()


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
        via = logos.souffle(rules_text, facts, outputs, timeout=120)
        if via is not None:
            return {p: set(rows) for p, rows in via.items()}
    # Pure-Python fallback — the mandatory engine.
    model = solve(rules_text, facts=facts)
    return {pred: set(model.query(pred)) for pred in outputs}


def backend_in_use() -> str:
    """Which backend :func:`solve_datalog` would pick under ``auto``."""
    return "souffle" if souffle_available() else "python"
