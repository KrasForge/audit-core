"""Render discharged analysis relations into harness assertions (#3268).

The gap this closes
-------------------
``logic/absint/`` carries a real fixpoint engine and several domains, and
``invariant_synth`` mines relations from observed states — but none of it could
ever produce a harness assertion. ``invariant_derivation._seeded_invariants``
hardcodes ``machineCheckable=False`` for every seed, with a correct rationale: a
seed's predicate is over *analysis variables*, not Solidity, and asserting a
mined guess would be a false green.

So the only source of a compiling expression was the hand-written
``invariant_library`` template set, and a target outside the recognised protocol
shapes got zero assertions no matter how much analysis ran over it.

This module supplies the two missing pieces, in the order the
``invariant_synth`` docstring prescribes — *mining ∪ templates → inductiveness
filter → proven/unknown split*:

1. :func:`render_predicate` — bind a predicate's variables to real zero-arg
   getters on the deploy target and emit Solidity, or refuse.
2. :func:`discharge_and_render` — run the pool through Houdini and promote
   **only** the survivors.

Two boundaries are deliberate, and neither is a limitation to route around:

* **The comparison and sum fragment only.** Houdini's ``parse_candidate``
  represents ``var op var`` and ``var op literal`` over ``<= >= == < >``, plus a
  unit-coefficient sum under an inequality (``a + b <= c``, the octagon shape
  #3351). Affine *equalities* (``a + b == k``, the Karr shape) are not in that
  fragment; they take the ``render_affine`` / ``discharge_affine`` lane below
  instead, which decides them exactly. Anything in neither stays a descriptive
  review target exactly as before.
* **A variable must bind to a getter the target actually exposes.** A mined cell
  name is whatever the harness logged; if no zero-arg getter answers to it, the
  rendered expression would not compile. Refusing is the only safe answer —
  ``invariant_library`` learned the same lesson in #1803/#2270.

A promoted invariant is therefore one that (a) was mined from observed states,
(b) is expressible in the interval domain, (c) survived the inductiveness filter
against a transition model, and (d) compiles against the target's own ABI.
Anything short of all four stays a candidate.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from fractions import Fraction

from audit_core.logic.absint.houdini import (
    PROVEN,
    PROVEN_UNDER,
    Store,
    Transition,
    guarantee_transition,
    havoc_transition,
    houdini,
    parse_candidate,
)
from audit_core.logic.absint.interval import Interval
from audit_core.logic.absint.karr import KarrDomain, parse_affine

__all__ = [
    "render_predicate",
    "render_affine",
    "transitions_from_writes",
    "init_store_from_samples",
    "discharge_affine",
    "discharge_and_render",
]

#: Comparison operators Houdini can represent, rendered verbatim into Solidity.
_SOLIDITY_OPS = frozenset({"<=", ">=", "==", "<", ">"})


def render_predicate(
    predicate: str,
    *,
    source_text: str,
    target_contract: str,
    instance: str = "target",
) -> str:
    """A Solidity boolean expression for *predicate*, or ``""`` when unbindable.

    Every variable must resolve to a zero-arg getter callable on the deploy
    target; otherwise the emitted assertion would not compile and would take the
    whole generated suite down with it. Returning ``""`` leaves the caller's
    existing "descriptive only" path untouched.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _exposes_getter,
    )

    cand = parse_candidate(predicate)
    if cand is None or cand.op not in _SOLIDITY_OPS:
        return ""

    def _bind(name: str) -> str:
        return (f"{instance}.{name}()"
                if _exposes_getter(source_text, target_contract, name) else "")

    # A sum left-hand side is the octagon's shape (#3351). Every summand has to
    # bind, and the sum is emitted as written: checked arithmetic makes an
    # overflowing sum revert rather than silently wrap, so the assertion cannot
    # pass for the wrong reason.
    bound = [_bind(name) for name in cand.summands()]
    if not all(bound):
        return ""
    left = " + ".join(bound)
    if cand.right_is_const:
        return f"{left} {cand.op} {cand.constant}"
    right = _bind(cand.right)
    if not right:
        return ""
    return f"{left} {cand.op} {right}"


def transitions_from_writes(
    writes_by_function: Mapping[str, Iterable[str]],
    *,
    call_guarantees: Sequence[Mapping] | None = None,
) -> list[Transition]:
    """One transition per state-changing function.

    *writes_by_function* maps a function name to the state cells it writes —
    the storage-write facts p1/p3 already extract. The abstraction is coarse but
    sound: a written cell becomes ⊤, so a candidate over it survives only if it
    holds however that cell moves.

    Passing an EMPTY mapping is meaningful and is not the same as passing
    nothing: Houdini refuses to run without transitions (every candidate would
    be vacuously inductive — "the loudest possible false green"), so an empty
    model yields no promotions rather than promoting everything.

    *call_guarantees* is ``interface-contracts.json``'s ``calleeGuarantees``
    block (#3364/#3365). Each entry adds one guarantee-backed cross-call
    transition beside the per-function ones, so a candidate whose truth depends
    on an external call can be decided *under the named assumption* instead of
    landing ``unknown`` against an all-⊤ opaque call. Absent, nothing changes:
    no extra transition, no assumption, and the same verdicts as before.
    """
    out = [havoc_transition(fn, writes)
           for fn, writes in sorted(writes_by_function.items())]
    for entry in call_guarantees or []:
        if not isinstance(entry, Mapping):
            continue
        transition = _guarantee_transition_from(entry)
        if transition is not None:
            out.append(transition)
    return out


def _guarantee_transition_from(entry: Mapping) -> Transition | None:
    """One ``calleeGuarantees`` entry as a cross-call transition, or None.

    An entry with neither a preserved cell nor a bound carries no abstraction —
    admitting it would add a transition that forgets everything and decides
    nothing, which is the opaque call it was supposed to replace.
    """
    component = str(entry.get("component") or entry.get("term") or "").strip()
    if not component:
        return None
    preserves = [str(p) for p in entry.get("preserves") or [] if str(p).strip()]
    cell = str(entry.get("cell") or "").strip()
    lo, hi = entry.get("lo"), entry.get("hi")
    bounds: dict[str, tuple[int, int]] = {}
    if cell and isinstance(lo, int) and isinstance(hi, int) and not isinstance(
            lo, bool) and not isinstance(hi, bool):
        bounds[cell] = (lo, hi)
    if not preserves and not bounds:
        return None
    assumption = str(entry.get("assumption") or "").strip() or component
    return guarantee_transition(
        f"call:{component}", preserves=preserves, bounds=bounds,
        assumptions=(assumption,))


def _side_terms(text: str):
    """One side of an equality as ``(terms, constant)``, or None if not affine.

    ``parse_affine`` returns None for a bare ``0`` (it reports nothing parsed
    rather than an empty-but-valid side), so a literal is handled here; anything
    else it rejects stays rejected.
    """
    stripped = str(text or "").strip()
    if not stripped:
        return None
    parsed = parse_affine(stripped)
    if parsed is not None:
        return parsed
    try:
        return {}, Fraction(int(stripped))
    except ValueError:
        return None


def _parse_equality(predicate: str):
    """``"a + b == c"`` → ``(terms, constant)`` for ``Σ terms·v == constant``.

    ``karr.parse_affine`` parses one SIDE of a relation — its grammar has no
    ``==`` — so an equality has to be split and normalised here:
    ``lhs == rhs`` is ``Σ(L−R)·v == c_rhs − c_lhs``. Anything with a different
    operator, or a side that is not affine, comes back None rather than being
    approximated.
    """
    text = str(predicate or "")
    if text.count("==") != 1:
        return None
    lhs_text, rhs_text = text.split("==")
    lhs = _side_terms(lhs_text)
    rhs = _side_terms(rhs_text)
    # BOTH sides must parse. Treating an unparseable side as zero silently
    # rewrote `totalIdle == totalAssets / 2` into `totalIdle == 0` — a false
    # assertion, and exactly the "guessing at the shape of a non-affine side"
    # karr.parse_affine refuses to do.
    if lhs is None or rhs is None:
        return None
    l_terms, l_const = lhs
    r_terms, r_const = rhs
    terms: dict = {}
    for name, coeff in l_terms.items():
        terms[name] = terms.get(name, Fraction(0)) + coeff
    for name, coeff in r_terms.items():
        terms[name] = terms.get(name, Fraction(0)) - coeff
    terms = {v: c for v, c in terms.items() if c != 0}
    if not terms:
        return None
    return terms, r_const - l_const


def render_affine(
    predicate: str,
    *,
    source_text: str,
    target_contract: str,
    instance: str = "target",
) -> str:
    """Solidity for an affine equality ``Σ cᵢ·vᵢ == k``, or ``""``.

    This is the conservation shape — ``totalIdle + totalDebt == totalAssets``,
    ``netAum == Σ positions + Σ base − Σ debts`` — that the interval domain
    cannot represent and :func:`render_predicate` therefore refuses. Karr's
    affine-equality domain *can*, so the relation gets a renderer of its own.

    Only integer coefficients are emitted. A rational coefficient would need a
    scaled rewrite to survive Solidity's integer division, and emitting
    ``a / 2 == b`` silently truncating is exactly the kind of "compiles but means
    something else" assertion this module exists to avoid.
    """
    from audit_core.phases.p5_dynamic_analysis.invariant_harness import (
        _exposes_getter,
    )

    parsed = _parse_equality(predicate)
    if parsed is None:
        return ""
    terms, constant = parsed
    if any(c.denominator != 1 for c in terms.values()):
        return ""
    if constant.denominator != 1:
        return ""
    if not all(_exposes_getter(source_text, target_contract, v) for v in terms):
        return ""

    # Split by sign so the emitted expression uses only additions on each side:
    # unsigned Solidity arithmetic would revert on an intermediate negative, so
    # `a - b == k` is rendered `a == k + b` rather than `a - b == k`.
    pos = [(v, int(c)) for v, c in sorted(terms.items()) if c > 0]
    neg = [(v, -int(c)) for v, c in sorted(terms.items()) if c < 0]
    k = int(constant)

    def _side(items: list[tuple[str, int]], literal: int) -> str:
        parts = [(f"{instance}.{v}()" if c == 1 else f"{c} * {instance}.{v}()")
                 for v, c in items]
        if literal or not parts:
            parts.append(str(literal))
        return " + ".join(parts)

    if k >= 0:
        return f"{_side(pos, 0)} == {_side(neg, k)}"
    return f"{_side(pos, -k)} == {_side(neg, 0)}"


def init_store_from_samples(samples: Sequence[Mapping]) -> Store:
    """The interval hull of every observed value, per cell — the initial state.

    Without an init store every cell reads as ⊤, and Houdini's ``IntervalDomain``
    is NON-RELATIONAL: it cannot decide ``a <= b`` between two ⊤ cells, so every
    relational candidate lands ``unknown`` and nothing is ever promoted. The
    observed samples are the only concrete information available about where the
    protocol actually sits, so the hull of them is the honest initial
    abstraction.

    Note what this does and does not buy. It is the hull of the states that were
    SAMPLED, so a candidate proven against it is inductive relative to that
    starting envelope — not proven from deployment. Fully relational reasoning
    (``a <= b`` regardless of magnitudes) needs the zone / difference-bound
    domain rather than intervals; that is a domain swap, not a bug here.
    """
    bounds: dict[str, tuple[int, int]] = {}
    for sample in samples:
        for name, value in sample.items():
            if isinstance(value, bool) or not isinstance(value, int):
                continue
            lo, hi = bounds.get(name, (value, value))
            bounds[name] = (min(lo, value), max(hi, value))
    return {name: Interval(lo, hi) for name, (lo, hi) in bounds.items()}


def discharge_affine(
    predicate: str,
    *,
    state_samples: Sequence[Mapping],
    writes_by_function: Mapping[str, Iterable[str]],
) -> tuple[bool, str]:
    """Is the affine equality entailed by the sample hull AND preserved?

    Returns ``(proven, reason)``. Two obligations, mirroring Houdini's:

    * **initiation** — the relation is entailed by the affine hull of the
      observed states. A relation the samples do not even support is not a
      candidate at all.
    * **preservation** — for every function, forgetting the cells it writes
      (the same coarse havoc abstraction :func:`transitions_from_writes` uses)
      must leave the relation still entailed. A write that destroys the equality
      leaves it a fuzz target, not an assertion.

    An empty transition model proves nothing, for the reason Houdini gives:
    every relation is vacuously preserved when nothing can change.
    """
    parsed = _parse_equality(predicate)
    if parsed is None:
        return False, "not an affine equality"
    terms, constant = parsed
    if not writes_by_function:
        return False, (
            "no transition model: every relation is vacuously preserved when "
            "nothing can change, so nothing is proven")
    variables = sorted({v for s in state_samples for v in s} | set(terms))
    if not variables:
        return False, "no observed state to build an affine hull from"

    dom = KarrDomain(variables)
    hull = dom.from_samples([
        {k: v for k, v in s.items()
         if isinstance(v, int) and not isinstance(v, bool)}
        for s in state_samples
    ])
    if hull.is_empty:
        return False, "no samples: the hull is bottom, which entails nothing"
    if not dom.entails(hull, terms, constant):
        return False, "the observed states do not entail the relation"

    for fn, writes in sorted(writes_by_function.items()):
        post = hull
        for cell in writes:
            post = dom.forget(post, cell)
        if not dom.entails(post, terms, constant):
            return False, (
                f"not preserved across {fn}, which writes "
                f"{sorted(set(writes))}")
    return True, (
        f"entailed by the affine hull of {len(state_samples)} sampled state(s) "
        f"and preserved across all {len(writes_by_function)} modelled function(s)")


def discharge_and_render(
    seeds: Sequence[Mapping],
    *,
    source_text: str,
    target_contract: str,
    writes_by_function: Mapping[str, Iterable[str]],
    state_samples: Sequence[Mapping] | None = None,
    instance: str = "target",
    call_guarantees: Sequence[Mapping] | None = None,
) -> dict:
    """Promote the seeds that are inductive AND compilable.

    Returns ``{"promoted": [...], "verdicts": [...], "status": str,
    "skippedReason": str, "notes": str}``. ``promoted`` entries carry
    ``{"predicate", "expression", "kind", "source"}`` and are the only ones a
    caller may mark ``machineCheckable``.

    A seed is dropped from the pool — never silently promoted — when it is
    outside the interval fragment, when a variable does not bind to a getter, or
    when Houdini does not return ``proven`` for it.

    ``proven-under-assumption`` (#3365) is deliberately **not** promoted. It is
    inductive only because a callee guarantee stood in for an opaque call, so
    emitting it as a harness assertion would produce a test that fails whenever
    the integrated protocol misbehaves — an alarm about someone else's code,
    dressed as a property of this one. It stays in ``verdicts`` with the
    assumptions it rests on, which is what the residual-trust-assumption stream
    reports.
    """
    by_expr: dict[str, dict] = {}
    candidates = []
    promoted: list[dict] = []
    affine_verdicts: list[dict] = []
    unrenderable = 0
    for i, seed in enumerate(seeds):
        predicate = str(seed.get("invariant") or "").strip()
        if not predicate:
            continue
        expression = render_predicate(
            predicate, source_text=source_text,
            target_contract=target_contract, instance=instance)
        if not expression:
            # Not in the interval/comparison fragment. It may still be an affine
            # equality, which Karr CAN represent and discharge — the conservation
            # shape the interval domain structurally cannot reach.
            affine_expr = render_affine(
                predicate, source_text=source_text,
                target_contract=target_contract, instance=instance)
            if affine_expr:
                ok, reason = discharge_affine(
                    predicate, state_samples=state_samples or [],
                    writes_by_function=writes_by_function)
                affine_verdicts.append({
                    "id": f"affine-{i:03d}", "expression": predicate,
                    "verdict": PROVEN if ok else "unknown", "reason": reason,
                    "domain": "karr-affine", "transition": "",
                    "counterexample": {},
                })
                if ok:
                    promoted.append({
                        "predicate": predicate, "expression": affine_expr,
                        "kind": str(seed.get("kind") or "affine"),
                        "source": str(seed.get("source") or "karr-affine"),
                    })
                continue
            unrenderable += 1
            continue
        cand = parse_candidate(predicate, id=f"seed-{i:03d}")
        if cand is None:
            unrenderable += 1
            continue
        candidates.append(cand)
        by_expr[cand.id] = {
            "predicate": predicate,
            "expression": expression,
            "kind": str(seed.get("kind") or "invariant"),
            "source": str(seed.get("source") or "sound-analysis"),
        }

    transitions = transitions_from_writes(
        writes_by_function, call_guarantees=call_guarantees)
    if not candidates:
        # The Karr lane may still have promoted; only report "nothing to do"
        # when BOTH domains came up empty.
        return {
            "promoted": promoted,
            "verdicts": affine_verdicts,
            "status": "run" if affine_verdicts else "skipped",
            "skippedReason": "" if affine_verdicts else (
                "no seed was representable in either the interval or the affine "
                "domain, or bindable to the target's getters"),
            "notes": (
                f"{len(promoted)} affine relation(s) promoted via Karr; "
                f"{unrenderable} seed(s) could not be rendered at all"),
        }

    init = init_store_from_samples(state_samples or []) or None
    result = houdini(candidates, transitions, init=init)
    for v in result.verdicts:
        if v.verdict == PROVEN and v.id in by_expr:
            promoted.append(by_expr[v.id])
    conditional = [
        {"predicate": by_expr[v.id]["predicate"], "assumptions": list(v.assumptions)}
        for v in result.verdicts
        if v.verdict == PROVEN_UNDER and v.id in by_expr
    ]

    notes = (
        f"{len(candidates)} seed(s) offered to the interval inductiveness "
        f"filter and {len(affine_verdicts)} to the Karr affine domain, "
        f"{unrenderable} withheld as unrenderable; {len(promoted)} "
        f"proven and promoted to harness assertions. A non-promoted seed "
        f"remains a review/fuzz target. It is not a refuted property unless "
        f"its verdict says so.")
    if conditional:
        notes += (
            f" {len(conditional)} further seed(s) are inductive only under a "
            f"callee guarantee ({', '.join(result.assumptions)}) and are held "
            f"back from the harness as residual trust assumptions.")
    return {
        "promoted": promoted,
        # The domain is the verdict's own since #3356 — Houdini now runs a zone /
        # octagon / Karr lane beside the interval one, and stamping "interval"
        # over the top would credit the fallback with a proof only a relational
        # domain could make. "interval" stays the default for a verdict that
        # predates the field.
        "provenUnderAssumption": conditional,
        "assumptions": list(result.assumptions),
        "verdicts": ([{**v.to_dict(), "domain": v.domain or "interval"}
                      for v in result.verdicts] + affine_verdicts),
        "status": result.status,
        "skippedReason": result.skipped_reason,
        "notes": notes,
    }
