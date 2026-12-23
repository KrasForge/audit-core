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

A **new capability, not a Datalog backend** (see ``openwiki/architecture/logic-layer.md``): gated behind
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
    """A single multiplicative factor → a z3 expr (fresh non-negative real per term).

    When an interface contract (#3364) supplies a bound for this exact call
    text, the bound is added as a hypothesis beside non-negativity. That is the
    #3365 substitution: the call stops being an unconstrained fresh real and
    becomes the callee's guarantee, so a candidate whose truth depends on the
    call becomes decidable. The used terms are recorded so the verdict can name
    the trust assumptions it rested on rather than reading as unconditional.
    """
    term = term.strip()
    while term.startswith("(") and term.endswith(")") and _balanced(term[1:-1]):
        term = term[1:-1].strip()
    if _NUM_RE.match(term):
        return z3.RealVal(float(term))
    # An opaque call / getter term: one fresh non-negative real, shared across
    # occurrences of the identical text so ``x <= x`` is a genuine tautology.
    if term not in env:
        v = z3.Real(f"t{len([k for k in env if not k.startswith('_')])}")
        env[term] = v
        env.setdefault("_hyp", []).append(v >= 0)
        bound = (env.get("_guarantees") or {}).get(term)
        if bound is not None:
            lo, hi = bound
            if lo is not None:
                env["_hyp"].append(v >= lo)
            if hi is not None:
                env["_hyp"].append(v <= hi)
            env.setdefault("_used", []).append(term)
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
    # Strip balanced outer parens first. `_split_top` only sees a comparator at
    # depth 0, so a fully-parenthesised expression — which is exactly what the
    # SpecIR lowering emits, `(handler.heldTotal() >= handler.ledgerTotal())` —
    # had no top-level operator and came back "unparsed". Every structural
    # family would have arrived at the solver undecidable. (#3310)
    expr = expr.strip()
    while expr.startswith("(") and expr.endswith(")") and _balanced(expr[1:-1]):
        expr = expr[1:-1].strip()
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


#: Returned by :func:`classify` when z3 is not installed. `classify` is a
#: module-level public function that referenced ``z3.Solver()`` with no
#: ``HAS_Z3`` guard — only ``run_invariant_discharge`` checked — so any caller
#: importing it directly in a z3-less environment got
#: ``NameError: name 'z3' is not defined`` instead of the documented graceful
#: degradation. (#2341)
UNAVAILABLE = "unavailable"

#: The candidate is not decidable against the bare fresh-real abstraction, but
#: IS entailed once the callee guarantees are assumed (#3365). A different claim
#: from ``tautology``, and it must never be flattened into one: a tautology
#: checks nothing, while this is a genuine property established by a trust
#: assumption the audit has not discharged.
ASSUMPTION_ENTAILED = "assumption-entailed"
#: The candidate is unsatisfiable once the callee guarantees are assumed: the
#: property and the guarantee cannot both hold. A lead, not a tautology.
ASSUMPTION_REFUTED = "assumption-refuted"


def _classify(
    expression: str, guarantees: dict[str, tuple[int | None, int | None]] | None,
) -> tuple[str, tuple[str, ...]]:
    """``(verdict, guaranteed terms used)`` for one expression."""
    env: dict[str, Any] = {}
    if guarantees:
        env["_guarantees"] = guarantees
    try:
        formula = _to_formula(expression, env)
    except Exception:
        return "unparsed", ()
    if formula is None:
        return "unparsed", ()
    hyp = env.get("_hyp", [])
    used = tuple(env.get("_used", []))
    # contradiction: inv is unsatisfiable under the hypotheses.
    s = z3.Solver()
    s.add(*hyp, formula)
    if s.check() == z3.unsat:
        return "contradiction", used
    # tautology: no admissible valuation falsifies inv.
    s2 = z3.Solver()
    s2.add(*hyp, z3.Not(formula))
    if s2.check() == z3.unsat:
        return "tautology", used
    return "contingent", used


def classify(
    expression: str,
    *,
    guarantees: dict[str, tuple[int | None, int | None]] | None = None,
) -> str:
    """z3-classify an invariant expression.

    Returns ``tautology | contradiction | contingent | unparsed``, or
    :data:`UNAVAILABLE` when z3 is not installed. (#2341)

    *guarantees* maps a call term exactly as it appears in the expression
    (``oracle.latestAnswer()``) to the ``(lo, hi)`` an interface contract says
    the callee guarantees. Supplied, the verdict is the one that holds **under
    those guarantees**, which is a different claim from the unconditional one;
    :func:`run_invariant_discharge` runs both and labels the difference rather
    than silently returning the stronger answer. (#3365)
    """
    if not HAS_Z3:
        return UNAVAILABLE
    return _classify(expression, guarantees)[0]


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


def _has_subtraction(expression: str) -> bool:
    """True when *expression* contains a binary ``-`` anywhere. (#2314)

    Distinguishes "a tautology over ℝ because nothing can go negative" from a
    genuine uint256 underflow property, which the unbounded-reals abstraction
    cannot see. Nesting is irrelevant — a subtraction inside parentheses can
    underflow just as well — so this is depth-agnostic; only a *unary* minus is
    excluded.
    """
    for i, c in enumerate(expression):
        if c == "-" and i > 0:
            # Look back past whitespace: `a() - b()` has a space before the `-`.
            j = i - 1
            while j >= 0 and expression[j].isspace():
                j -= 1
            prev = expression[j] if j >= 0 else ""
            nxt = expression[i + 1] if i + 1 < len(expression) else ""
            # A unary minus (`x <= -1`) and `->` / `--` are not subtraction.
            if prev and prev not in "(<>=!+-*/%&|^," and nxt not in (">", "-"):
                return True
    return False


def guarantees_from_contracts(
    interface_contracts: dict | None,
) -> tuple[dict[str, tuple[int | None, int | None]], dict[str, str]]:
    """``(bounds by call term, assumption label by call term)`` (#3365).

    Only a guarantee that actually bounds a value is admitted. A ``preserves``
    guarantee constrains the callee's effect on storage, which the Houdini lane
    reads; it says nothing about the value of a term in an expression, so
    letting it through here would attach an assumption to a verdict it had no
    part in.

    The labels exist so a verdict names the *contract* it rests on
    (``AG-007``) rather than the raw call text. A reader chasing a caveat needs
    the contract's row, which carries the callee, the assume side and why it
    could not be discharged.
    """
    bounds: dict[str, tuple[int | None, int | None]] = {}
    labels: dict[str, str] = {}
    for entry in (interface_contracts or {}).get("calleeGuarantees") or []:
        if not isinstance(entry, dict):
            continue
        term = str(entry.get("term") or "").strip()
        lo, hi = entry.get("lo"), entry.get("hi")
        lo = lo if isinstance(lo, int) and not isinstance(lo, bool) else None
        hi = hi if isinstance(hi, int) and not isinstance(hi, bool) else None
        if not term or (lo is None and hi is None):
            continue
        bounds[term] = (lo, hi)
        assumption = str(entry.get("assumption") or "").strip()
        component = str(entry.get("component") or "").strip()
        labels[term] = (
            f"{assumption} ({component})" if assumption and component
            else assumption or component or term)
    return bounds, labels


def run_invariant_discharge(
    invariant_derivation: dict | None,
    source_text: str = "",
    *,
    interface_contracts: dict | None = None,
) -> InvariantDischarge:
    """Statically discharge the machine-checkable derived invariants (#2014).

    *invariant_derivation* is an invariant-derivation.json payload (#1986). No-ops
    (status ``skipped``) when z3 is absent.

    **A second candidate source: the structural families.** (#3310) The
    derivation is keyed on protocol *shape* (``is_erc4626``, ``is_amm``,
    ``is_lending``, …), so on any target outside those shapes it yields nothing
    and discharge is vacuous by construction — measured across the 102 Web3Bugs
    targets, 79% get zero candidates, so z3 sat idle on roughly four out of five
    real audits with the artifact reporting ``candidatesConsidered: 0`` and the
    solver reporting ``available, ran``.

    ``source_text`` lets the structural families (:mod:`invariant_families`,
    keyed on what the contract is *made of*) contribute candidates too: 212
    machine-checkable invariants across the same corpus, 19% of targets with
    zero. Discharge is arguably *more* valuable there — a family is generated
    rather than hand-vetted, so "is this property vacuous?" is exactly the
    question worth asking before it ships. The shape-keyed derivation stays a
    supported input; this adds a source rather than replacing one.

    **Lifting the opaque-call ceiling.** (#3365) ``interface_contracts`` is
    ``interface-contracts.json``: where it carries a bound for a call term, that
    bound replaces the fresh unconstrained real, and a candidate that was
    ``contingent`` purely because the call could return anything is decided. The
    two runs are kept apart on purpose — the bare verdict says what holds
    unconditionally, the guaranteed one what holds under the callee's contract,
    and only the second carries the trust assumptions in ``assumptions``. A
    result that leaned on an undischarged external guarantee therefore reads
    "assumption-entailed", never "tautology".
    """
    cands = [c for c in (invariant_derivation or {}).get("candidateInvariants") or []
             if isinstance(c, dict)]
    cands.extend(_family_candidates(source_text))
    checkable = [c for c in cands if c.get("machineCheckable") and c.get("expression")]
    guarantees, labels = guarantees_from_contracts(interface_contracts)
    if not HAS_Z3:
        return InvariantDischarge(
            status="skipped",
            skippedReason="z3 not installed (pip install 'audit-core[solvers]')",
            candidatesConsidered=len(cands),
            machineCheckable=len(checkable),
            interfaceContracts=len(guarantees),
            notes="static invariant discharge requires the z3 solver")

    monotone_ok = _monotone_preservation_proven()
    verdicts: list[InvariantVerdict] = []
    counts = {"tautology": 0, "contradiction": 0, "contingent": 0, "unparsed": 0,
              ASSUMPTION_ENTAILED: 0, ASSUMPTION_REFUTED: 0}
    for c in checkable:
        expr = str(c["expression"])
        kind = classify(expr)
        assumptions: list[str] = []
        if guarantees and kind == "contingent":
            # Only a candidate the bare abstraction could not decide is worth
            # re-running: a tautology or contradiction is already settled, and
            # re-deciding it under a guarantee would attach a trust assumption
            # to a verdict that never needed one.
            guarded, used = _classify(expr, guarantees)
            if used and guarded in ("tautology", "contradiction"):
                kind = (ASSUMPTION_ENTAILED if guarded == "tautology"
                        else ASSUMPTION_REFUTED)
                assumptions = [labels.get(t, t) for t in used]
        counts[kind] += 1
        # `_monotone_preservation_proven()` discharges a FIXED lemma that
        # mentions nothing about the target — it takes no arguments and its
        # query is constant — so stamping each contingent bound
        # "preserved-under-monotone-transition" advertised a per-invariant proof
        # that was never made: nothing verified that THIS protocol's transition
        # relation is monotone. The label now says what was actually
        # established, and names the assumption it rests on. (#2313)
        preservation = (
            "shape-eligible-for-monotone-preservation-lemma "
            "(assumes a monotone transition; not verified for this protocol)"
            if kind == "contingent" and monotone_ok
            and _split_top(expr, ("<=", ">=")) is not None
            else "")
        # The abstraction models every opaque call term as a fresh non-negative
        # *real* with no upper bound and no wraparound/revert semantics, so an
        # invariant whose whole content is "this subtraction does not underflow"
        # (`totalAssets() >= totalAssets() - fees()`) is a tautology over ℝ —
        # while over uint256 it is exactly the property worth fuzzing. Calling
        # it degenerate told the reviewer and the fuzz lane to discard a genuine
        # property, so a subtraction makes the tautology verdict non-degenerate.
        # (#2314)
        subtractive = kind == "tautology" and _has_subtraction(expr)
        # An assumption-entailed verdict is emphatically NOT degenerate. It is a
        # real property that the callee's guarantee establishes, so marking it
        # degenerate would tell the fuzz lane to drop the one candidate whose
        # truth now depends on an external party keeping its word. (#3365)
        note = ""
        if subtractive:
            note = (
                "tautology only over unbounded reals: the abstraction has no "
                "uint256 wraparound, so this is a real underflow property. "
                "Keep it for the fuzz lane")
        elif kind == ASSUMPTION_ENTAILED:
            note = (
                "undecidable against an unconstrained external call, and "
                "entailed once the callee guarantee is assumed. Holds under "
                f"the trust assumption on {', '.join(assumptions)}, not "
                "unconditionally")
        elif kind == ASSUMPTION_REFUTED:
            note = (
                "the candidate and the callee guarantee cannot both hold. A "
                f"lead against {', '.join(assumptions)}: either the guarantee "
                "is wrong or the candidate is")
        verdicts.append(InvariantVerdict(
            id=str(c.get("id", "")),
            contract=str(c.get("contract", "")),
            family=str(c.get("family", "")),
            expression=expr,
            verdict=kind,
            degenerate=kind in ("tautology", "contradiction") and not subtractive,
            preservation=preservation,
            note=note,
            assumptions=assumptions,
        ))

    degen = counts["tautology"] + counts["contradiction"]
    conditional = counts[ASSUMPTION_ENTAILED] + counts[ASSUMPTION_REFUTED]
    notes = (
        f"discharged {len(checkable)} machine-checkable invariant(s): "
        f"{counts['tautology']} tautology, {counts['contradiction']} contradiction, "
        f"{counts['contingent']} contingent, {counts['unparsed']} unparsed"
        + (f"; {degen} degenerate (trivially true / vacuous) flagged" if degen else "")
        + (f"; {conditional} decided only under {len(guarantees)} callee "
           f"guarantee(s) and labelled with the trust assumption they rest on"
           if conditional else "")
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
        assumptionEntailed=counts[ASSUMPTION_ENTAILED],
        assumptionRefuted=counts[ASSUMPTION_REFUTED],
        interfaceContracts=len(guarantees),
        notes=notes,
    )


def _family_candidates(source_text: str) -> list[dict]:
    """Structural-family invariants as discharge candidates. (#3310)

    Each family already carries a SpecIR term lowered to a Foundry expression, so
    this is a source change rather than new machinery. A family whose backend
    lowering failed carries no expression and is skipped — it cannot be
    discharged, and counting it would inflate ``candidatesConsidered`` with
    something no solver ever saw.
    """
    if not source_text:
        return []
    from audit_core.phases.p5_dynamic_analysis.invariant_families import derive

    _facts, families = derive(source_text)
    return [
        {
            "id": fam.id,
            "expression": fam.expression,
            "machineCheckable": True,
            "source": "invariant_families",
            "description": fam.description,
        }
        for fam in families if fam.expression
    ]
