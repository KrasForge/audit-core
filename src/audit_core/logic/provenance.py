"""Why-provenance helpers for the logic layer (#1989).

The engine (#1985) records, for each derived tuple, the rule + the ground facts
that produced it (a :class:`~audit_core.logic.datalog.Derivation` proof tree).
This module turns that proof into the shapes consumers surface — so every derived
conclusion (a candidate invariant #1986, a promotion decision #1987, a taint flow
#1988) explains *why* it holds, in one place instead of a per-module copy.

Three views of one proof:

* :func:`leaf_facts` — the flat, sorted base (EDB) facts at the leaves: the
  minimal preconditions that fired. This is what most artefacts carry.
* :func:`proof_tree` — the full nested derivation as a JSON-serialisable dict, for
  a reviewer who wants the whole chain.
* :func:`explain` — a human-readable multi-line proof (delegates to
  :meth:`Derivation.explain`).

A provenance-backed conclusion cannot be a templated non-sequitur (cf. #1966 /
#1974): it either has a real fact chain or it does not fire.
"""

from __future__ import annotations

from audit_core.logic.datalog import Const, Derivation


def format_fact(pred: str, args: tuple[Const, ...]) -> str:
    """Render a ground fact as ``pred("a", 9)`` — strings quoted, numbers bare."""
    inner = ", ".join(f'"{a}"' if isinstance(a, str) else str(a) for a in args)
    return f"{pred}({inner})"


def leaf_facts(deriv: Derivation | None) -> list[str]:
    """The sorted, de-duplicated base facts at the leaves of a proof tree.

    These are the minimal preconditions that fired — the compact provenance an
    artefact carries so "why did this hold here?" is inspectable.
    """
    if deriv is None:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def walk(node: Derivation) -> None:
        if node.rule is None:  # base (EDB) fact leaf
            s = format_fact(node.pred, node.args)
            if s not in seen:
                seen.add(s)
                out.append(s)
            return
        for p in node.premises:
            walk(p)

    walk(deriv)
    return sorted(out)


def rule_chain(deriv: Derivation | None) -> list[str]:
    """The sorted, de-duplicated rule names used anywhere in the proof tree.

    Complements :func:`leaf_facts`: the *rules* that fired (the "via R1, R2"
    chain), so a dispute lane can check the reasoning, not just the premises. A
    proof with no derived steps (a bare fact) has an empty chain.
    """
    if deriv is None:
        return []
    out: list[str] = []
    seen: set[str] = set()

    def walk(node: Derivation) -> None:
        if node.rule is not None and node.rule not in seen:
            seen.add(node.rule)
            out.append(node.rule)
        for p in node.premises:
            walk(p)

    walk(deriv)
    return sorted(out)


def proof_tree(deriv: Derivation | None) -> dict | None:
    """The full derivation as a JSON-serialisable nested dict, or ``None``.

    ``{"fact": "pred(...)", "rule": <rule str | None>, "premises": [ ... ]}`` — a
    base fact has ``rule: None`` and no premises.
    """
    if deriv is None:
        return None
    return {
        "fact": format_fact(deriv.pred, deriv.args),
        "rule": deriv.rule,
        "premises": [proof_tree(p) for p in deriv.premises],
    }


def explain(deriv: Derivation | None) -> str:
    """A human-readable, multi-line proof tree (``""`` when absent)."""
    return deriv.explain() if deriv is not None else ""
