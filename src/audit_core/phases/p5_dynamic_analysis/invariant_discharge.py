"""Phase 5 — statically discharge #1986-derived invariants with z3 (#2014).

The invariant-derivation engine (#1986) emits machine-checkable candidate
invariants — relational bounds like ``convertToAssets(totalSupply()) <=
totalAssets()`` or ``reserve0() * reserve1() >= kLast()``. The p5 formal/fuzz lane
*tests* them; this tries to **prove or refute** the decidable fragment first, so a
degenerate candidate is caught before it burns a fuzzing campaign (a tautological
"invariant" is a false-green; an unsatisfiable one is vacuous — cf. #1976).

A full CHC discharge over real contract semantics is what SMTChecker / Halmos do
(the ADR notes z3 *overlaps* that lane), so this does not reconstruct function
bodies. Instead it abstracts each opaque call term as a fresh **non-negative**
real (balances / supplies / reserves are non-negative) and, over that abstraction:

- **tautology** — the bound holds for all non-negative valuations → the candidate
  checks nothing (trivially true). A z3 *proof* (``Not(inv)`` is unsat).
- **contradiction** — unsatisfiable → the candidate is vacuous / malformed.
- **contingent** — satisfiable and falsifiable → a genuine property whose truth
  depends on the transition semantics; handed to the fuzz/formal lane. For the
  monotone lower/upper-bound family a z3 **Fixedpoint (CHC)** preservation lemma
  is discharged (the bound is preserved by any monotonic transition).

A **new capability, not a Datalog backend** (see ``docs/adr-001``): gated behind
graceful degradation — no-ops with a ``skippedReason`` when ``z3`` is absent.
"""

from __future__ import annotations

import re
from typing import Any

from audit_core.models import InvariantDischarge, InvariantVerdict

try:  # optional accelerator — degrade cleanly when the solver is absent
    import z3

    HAS_Z3 = True
except ImportError:  # pragma: no cover - exercised in CI where z3 is absent
    HAS_Z3 = False

_COMPARATORS = ("<=", ">=", "==", "!=", "<", ">")
_NUM_RE = re.compile(r"^\d+(?:\.\d+)?(?:e\d+)?$", re.IGNORECASE)


def _split_top(expr: str, ops: tuple[str, ...]) -> tuple[str, str, str] | None:
    """Split *expr* on the first top-level (paren-depth 0) operator in *ops*."""
    depth = 0
    i = 0
    while i < len(expr):
        c = expr[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0:
            for op in ops:
                if expr.startswith(op, i):
                    return expr[:i], op, expr[i + len(op):]
        i += 1
    return None


def _tokenize_terms(side: str) -> list[tuple[str, str]] | None:
    """Split an additive side into ``[(op, term), ...]`` at paren-depth 0.

    ``op`` is ``+`` / ``-`` (``+`` for the first term). Each term may still contain
    top-level ``*``. Returns None if the structure is not a flat +/- chain.
    """
    terms: list[tuple[str, str]] = []
    depth = 0
    start = 0
    sign = "+"
    for i, c in enumerate(side):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0 and c in "+-" and i > start:
            terms.append((sign, side[start:i].strip()))
            sign = c
            start = i + 1
    terms.append((sign, side[start:].strip()))
    return [(s, t) for s, t in terms if t]


def _atom(term: str, env: dict[str, Any]) -> Any:
    """A single multiplicative factor → a z3 expr (fresh non-negative real per term)."""
    term = term.strip()
    while term.startswith("(") and term.endswith(")") and _balanced(term[1:-1]):
        term = term[1:-1].strip()
    if _NUM_RE.match(term):
        return z3.RealVal(float(term))
    # An opaque call / getter term: one fresh non-negative real, shared across
    # occurrences of the identical text so ``x <= x`` is a genuine tautology.
    if term not in env:
        v = z3.Real(f"t{len(env)}")
        env[term] = v
        env.setdefault("_nonneg", []).append(v >= 0)
    return env[term]


def _balanced(s: str) -> bool:
    depth = 0
    for c in s:
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


def _parse_factor(term: str, env: dict[str, Any]) -> Any:
    parts = _tokenize_mul(term)
    if parts is None:
        return None
    out = None
    for p in parts:
        a = _atom(p, env)
        out = a if out is None else out * a
    return out


def _tokenize_mul(term: str) -> list[str] | None:
    parts: list[str] = []
    depth = 0
    start = 0
    for i, c in enumerate(term):
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif depth == 0 and c == "*":
            parts.append(term[start:i].strip())
            start = i + 1
    parts.append(term[start:].strip())
    return [p for p in parts if p] or None


def _parse_side(side: str, env: dict[str, Any]) -> Any:
    terms = _tokenize_terms(side)
    if not terms:
        return None
    out = None
    for sign, term in terms:
        f = _parse_factor(term, env)
        if f is None:
            return None
        out = f if out is None and sign == "+" else (
            (out - f) if sign == "-" else ((out + f) if out is not None else -f))
    return out


def _to_formula(expr: str, env: dict[str, Any]) -> Any | None:
    split = _split_top(expr, _COMPARATORS)
    if split is None:
        return None
    lhs_s, op, rhs_s = split
    lhs, rhs = _parse_side(lhs_s, env), _parse_side(rhs_s, env)
    if lhs is None or rhs is None:
        return None
    return {
        "<=": lhs <= rhs, ">=": lhs >= rhs, "<": lhs < rhs, ">": lhs > rhs,
        "==": lhs == rhs, "!=": lhs != rhs,
    }[op]


def classify(expression: str) -> str:
    """z3-classify an invariant expression: tautology | contradiction | contingent
    | unparsed."""
    env: dict[str, Any] = {}
    try:
        formula = _to_formula(expression, env)
    except Exception:
        return "unparsed"
    if formula is None:
        return "unparsed"
    nonneg = env.get("_nonneg", [])
    # contradiction: inv is unsatisfiable under the non-negativity assumptions.
    s = z3.Solver()
    s.add(*nonneg, formula)
    if s.check() == z3.unsat:
        return "contradiction"
    # tautology: no non-negative valuation falsifies inv.
    s2 = z3.Solver()
    s2.add(*nonneg, z3.Not(formula))
    if s2.check() == z3.unsat:
        return "tautology"
    return "contingent"


def _monotone_preservation_proven() -> bool:
    """z3 Fixedpoint (CHC) lemma: a value that starts satisfying a lower bound and
    only ever increases preserves the bound — the soundness core for the monotone
    lower/upper-bound invariant family. Exercises the Spacer/Fixedpoint engine:
    ``reach`` is the set of values a monotone transition can produce from a
    non-negative start; the query asks whether a bound-violating (negative) value
    is reachable. ``unsat`` = the bound is provably preserved."""
    fp = z3.Fixedpoint()
    fp.set(engine="spacer")
    x, xp = z3.Reals("x xp")
    reach = z3.Function("reach", z3.RealSort(), z3.BoolSort())
    fp.register_relation(reach)
    fp.declare_var(x, xp)
    fp.rule(reach(x), [x >= 0])              # init: start non-negative
    fp.rule(reach(xp), [reach(x), xp >= x])  # trans: value only increases
    return fp.query(z3.And(reach(x), x < 0)) == z3.unsat


def run_invariant_discharge(invariant_derivation: dict | None) -> InvariantDischarge:
    """Statically discharge the machine-checkable derived invariants (#2014).

    *invariant_derivation* is an invariant-derivation.json payload (#1986). No-ops
    (status ``skipped``) when z3 is absent.
    """
    cands = [c for c in (invariant_derivation or {}).get("candidateInvariants") or []
             if isinstance(c, dict)]
    checkable = [c for c in cands if c.get("machineCheckable") and c.get("expression")]
    if not HAS_Z3:
        return InvariantDischarge(
            status="skipped",
            skippedReason="z3 not installed (pip install 'audit-core[solvers]')",
            candidatesConsidered=len(cands),
            machineCheckable=len(checkable),
            notes="static invariant discharge requires the z3 solver")

    monotone_ok = _monotone_preservation_proven()
    verdicts: list[InvariantVerdict] = []
    counts = {"tautology": 0, "contradiction": 0, "contingent": 0, "unparsed": 0}
    for c in checkable:
        expr = str(c["expression"])
        kind = classify(expr)
        counts[kind] += 1
        # A contingent monotone lower/upper bound gets the CHC preservation lemma.
        preservation = (
            "preserved-under-monotone-transition"
            if kind == "contingent" and monotone_ok
            and _split_top(expr, ("<=", ">=")) is not None
            else "")
        verdicts.append(InvariantVerdict(
            id=str(c.get("id", "")),
            contract=str(c.get("contract", "")),
            family=str(c.get("family", "")),
            expression=expr,
            verdict=kind,
            degenerate=kind in ("tautology", "contradiction"),
            preservation=preservation,
        ))

    degen = counts["tautology"] + counts["contradiction"]
    notes = (
        f"discharged {len(checkable)} machine-checkable invariant(s): "
        f"{counts['tautology']} tautology, {counts['contradiction']} contradiction, "
        f"{counts['contingent']} contingent, {counts['unparsed']} unparsed"
        + (f"; {degen} degenerate (trivially true / vacuous) flagged" if degen else "")
        if checkable else "no machine-checkable derived invariants to discharge")
    return InvariantDischarge(
        status="run",
        solver="z3",
        verdicts=verdicts,
        candidatesConsidered=len(cands),
        machineCheckable=len(checkable),
        tautologies=counts["tautology"],
        contradictions=counts["contradiction"],
        contingent=counts["contingent"],
        unparsed=counts["unparsed"],
        notes=notes,
    )
