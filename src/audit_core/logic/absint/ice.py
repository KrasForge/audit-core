"""ICE inductive-invariant synthesis, seeded from pipeline traces (#3357).

Houdini (#3093) is a **filter**. It returns the strongest inductive subset of a
candidate pool and can never invent a predicate the pool did not contain. But the
property an auditor cares about is usually *not inductive alone*: ``P`` needs
``P ∧ Aux`` where ``Aux`` is a strengthening — a conservation law, an ordering —
that no template, Datalog rule or miner proposed. Houdini cannot synthesise
``Aux``; it can only drop what it was handed. So the properties that matter most
sat in the ``unknown`` bucket and went to the fuzz lane, which is precisely the
outcome the filter exists to avoid.

**ICE** is Houdini turned active. A *learner* proposes a candidate from a
hypothesis space; a *teacher* answers with one of three counterexamples — a
**positive** state the candidate wrongly excludes, a **negative** state it wrongly
includes, or an **implication pair** ``(s, s')`` where a transition breaks
preservation. The implication counterexample is what makes the learned invariant
*inductive* specifically rather than merely consistent with the data.

audit-core is unusually well placed because the pipeline already produces all
three, which is what :func:`examples_from_pipeline` reads:

- **positive** states — the p5 fuzz-lane state dumps (``invariant_synth``
  samples), and fork-history mining when #3353 lands. Both arrive here as the
  same ``list[dict]``, so that dependency is a supplier swap and not a rewrite.
- **negative** states — p6 PoC / exploit replays, and Houdini's own ``refuted``
  counterexamples.
- **implication pairs** — consecutive states of an ordered trace, and the
  concrete image of a positive state under a modelled transition.

The learner and the teacher
---------------------------
The **learner** is the strongest conjunction of
:mod:`~audit_core.logic.absint.invariant_synth` relations (bounds, orderings,
conservation, differences) plus the octagon's sum bounds that holds on every
positive state. That is the hypothesis space, stated plainly: an ``Aux`` outside
those fragments is not reachable from here, and the run says so rather than
pretending otherwise.

The **teacher** is the relational Houdini check (#3356), not z3. That is a
deliberate choice and not a shortcut. The teacher's job is to decide preservation
over *this* transition model, and the effect model the relational domains read is
exactly that model; a solver run over a call-abstracted body would decide a
different system — the same trap the EVM-ceiling paragraph below describes. The
teacher is sound and incomplete, so it can fail to converge where a solver would
succeed, and an unconverged run degrades to a fuzz target rather than to a false
proven. A proof-producing backend is the upgrade path, and it changes only
:func:`_teacher`.

The implication counterexample is consumed in two places, and they are the same
refinement seen from two sides. Concretely, a trace pair whose successor breaks
the hypothesis proves the successor is reachable, so it joins the positive set
and the hypothesis weakens. Abstractly, inside the teacher, Houdini's fixpoint
drops exactly the conjunct a post-image falsifies. Each round therefore either
converges, weakens the hypothesis, or stops: it cannot loop.

The EVM ceiling, stated rather than glossed
-------------------------------------------
ICE inherits whatever transition model it is given. On a call-abstracted
transition it discovers invariants of the *abstraction*, not of the contract:
reentrancy means the EVM transition relation is not closed, and that, not the
invariant search, is the real bottleneck. So the honest scope is **ICE over the
closed fragment** — functions whose transition is fully modelled. A transition
that declares :attr:`~audit_core.logic.absint.houdini.Transition.external_calls`
is reported out-of-fragment and is *not* fed to the teacher, and its presence
alone keeps the run from being marked verified.

Modular 2^256 arithmetic is the second ceiling. An invariant sound over ℤ can be
unsound under wraparound, and the effect vocabulary is exact-ℤ. So every closed
transition's image of the positive envelope is checked to stay inside
``uint<bits>``: a transition that can leave it is recorded and the run is not
verified. That is the "restricted to a proven-non-wrapping range" half of the
obligation; a bitvector teacher would be the other half.

Craig interpolation — synthesising ``Aux`` from the UNSAT proof of an infeasible
counterexample path — is the sibling generator and is deliberately *not* here. It
needs a proof-producing solver over the real body and applies to the same closed
fragment, so it is a scoped future direction rather than planned work.

Where it runs
-------------
``invariant_derivation`` calls :func:`strengthen_unknown` *before* the
render-and-Houdini gate, not after it: a strengthening's whole purpose is to be
in the pool the gate reads. The transitions it hands over are tagged from the
sources, so a function that calls out — or whose body did not parse — arrives
out-of-fragment instead of as a havoc masquerading as a closed relation. Fed only
havocs, the loop honestly reports converging on nothing; it earns its keep once
the transition model is richer, which is what #3365 (callee guarantees) and
#3096 (the storage-transition relation) are for.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache

from audit_core.logic.absint.houdini import (
    ASSIGN,
    ASSIGN_CONST,
    FORGET,
    HOLDS,
    PROVEN,
    REFUTED,
    SHIFT,
    VIOLATED,
    Candidate,
    Effect,
    HoudiniResult,
    Store,
    Transition,
    apply_effects,
    filter_candidates,
    houdini,
    parse_affine_candidate,
    parse_candidate,
)
from audit_core.logic.absint.interval import Interval, IntervalDomain

__all__ = [
    "POSITIVE",
    "NEGATIVE",
    "IMPLICATION",
    "Example",
    "IceResult",
    "IceRun",
    "examples_from_pipeline",
    "synthesize",
    "strengthen_unknown",
]

POSITIVE = "positive"
NEGATIVE = "negative"
IMPLICATION = "implication"

#: Learner rounds. Each one either converges or adds a positive state, and the
#: positive set only grows, so the loop terminates on its own; this is the belt
#: to that braces, so a pathological example set cannot spin.
_MAX_ROUNDS = 8

#: Properties one :func:`strengthen_unknown` pass will try to strengthen. ICE is
#: the expensive end of the derivation, and running it over an unbounded unknown
#: set would put a p5 phase behind a loop nobody budgeted for.
_MAX_PROPERTIES = 4

_NO_PROPERTY = (
    "the property is not expressible in the candidate grammar, so there is "
    "nothing to strengthen")
_NO_CLOSED = (
    "no transition is in the closed fragment: every supplied function makes an "
    "external call, so its transition relation is not closed and an invariant "
    "learned over it would be an invariant of the abstraction")
_NO_TRANSITIONS = (
    "no transition model was supplied, so preservation was never checked")
_STARVED = (
    "fewer than two distinct positive states: a hypothesis learned from one "
    "state is an artifact of how little was observed, not a property of the "
    "protocol")

#: A rendered abstract cell, as ``Interval.__str__`` and the relational lanes
#: write it. Read back to recover a concrete representative of a refutation's
#: counterexample box.
_BOX_RE = re.compile(r"^\s*\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\s*$")
_INT_RE = re.compile(r"^\s*-?\d+\s*$")
#: A storage cell name, as a witness keys its entries. Anything else in a witness
#: is a derived quantity rather than a variable.
_CELL_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")


def _numeric(state: Mapping) -> dict[str, int]:
    """*state* restricted to integer cells. A bool is a flag, not a quantity."""
    return {str(name): value for name, value in state.items()
            if isinstance(value, int) and not isinstance(value, bool)}


@dataclass(frozen=True, slots=True)
class Example:
    """One counterexample the teacher answers with, or the pipeline supplies.

    ``state`` is carried as a sorted tuple of pairs rather than a dict so the
    example is hashable and two runs that saw the same state deduplicate it. A
    positive set with the same state recorded fifty times is one observation,
    and counting it fifty times is how a degenerate trace clears a threshold.
    """

    kind: str
    state: tuple[tuple[str, int], ...]
    #: The post-state of an implication pair; empty for the other two kinds.
    successor: tuple[tuple[str, int], ...] = ()
    #: Which pipeline artifact produced it. An example with no provenance cannot
    #: be argued with, and the whole point of #3357 is that these are not
    #: hand-authored.
    source: str = ""
    #: The transition an implication pair crossed.
    transition: str = ""
    #: For a negative: the predicate this state is known to break. A state that
    #: violates some *other* candidate is not thereby a bad state for the
    #: property under synthesis, and conflating the two would let ICE reject a
    #: correct strengthening.
    violates: str = ""

    @property
    def mapping(self) -> dict[str, int]:
        return dict(self.state)

    @property
    def successor_mapping(self) -> dict[str, int]:
        return dict(self.successor)

    def to_dict(self) -> dict:
        out = {
            "kind": self.kind,
            "state": dict(self.state),
            "source": self.source,
        }
        if self.successor:
            out["successor"] = dict(self.successor)
        if self.transition:
            out["transition"] = self.transition
        if self.violates:
            out["violates"] = self.violates
        return out


def positive(state: Mapping, *, source: str = "") -> Example:
    """A state the invariant must admit."""
    return Example(POSITIVE, tuple(sorted(_numeric(state).items())), source=source)


def negative(state: Mapping, *, source: str = "", violates: str = "") -> Example:
    """A state the invariant must exclude."""
    return Example(NEGATIVE, tuple(sorted(_numeric(state).items())),
                   source=source, violates=violates)


def implication(pre: Mapping, post: Mapping, *, source: str = "",
                transition: str = "") -> Example:
    """``Inv(pre) ⟹ Inv(post)`` — the counterexample that forces inductiveness."""
    return Example(IMPLICATION, tuple(sorted(_numeric(pre).items())),
                   successor=tuple(sorted(_numeric(post).items())),
                   source=source, transition=transition)


# ── Sourcing the three example kinds from the pipeline ───────────────────────


def _cell_value(text: str) -> int | None:
    """A concrete representative of a rendered abstract cell, or None.

    A ``violated`` verdict means the candidate fails on *every* state of the box,
    so any point in it is a genuine negative — the low corner is as good as any
    and is the one that always exists. ``⊥``, ``unbounded`` and ``unpinned`` name
    no point and are skipped rather than guessed at.
    """
    box = _BOX_RE.match(str(text))
    if box is not None:
        return int(box.group(1))
    return int(text) if _INT_RE.match(str(text)) else None


def examples_from_pipeline(
    *,
    state_samples: Sequence[Mapping] | None = None,
    ordered: bool = False,
    houdini_result: HoudiniResult | None = None,
    exploit_states: Sequence[Mapping] | None = None,
    transitions: Sequence[Transition] | None = None,
    bits: int = 256,
) -> tuple[Example, ...]:
    """The three example kinds, read out of what the pipeline already produced.

    - *state_samples* are the p5 fuzz-lane dumps (``samples_from_forge_json``),
      and are the slot fork-history mining (#3353) fills when it lands. Every one
      is a **positive**; with *ordered* they are a step sequence, so each
      consecutive pair is also an **implication**.
    - *transitions* whose effect model is present give a second, sharper
      implication source: the concrete image of each positive state under each
      modelled transition. Concrete, because effects are deterministic on a
      concrete state — no abstraction is involved and no precision is lost.
    - *houdini_result* contributes a **negative** per refuted verdict, tagged with
      the predicate that state breaks.
    - *exploit_states* are p6 PoC replays: states the protocol reached that it
      must not have. They carry no predicate, which is the right reading — a
      state an exploit produced is bad on its own terms.

    Nothing is hand-authored and nothing is invented: a sample the artifact does
    not carry produces no example, which is why a starved run reports being
    starved instead of learning from a set it made up.
    """
    out: list[Example] = []
    samples = [_numeric(s) for s in (state_samples or [])]
    samples = [s for s in samples if s]
    for state in samples:
        out.append(positive(state, source="p5-state-samples"))
    if ordered:
        for pre, post in zip(samples, samples[1:], strict=False):
            out.append(implication(pre, post, source="p5-state-samples",
                                   transition="<trace-step>"))
    for t in transitions or ():
        if not t.effects:
            continue
        for state in samples:
            image = _concrete_image(state, t.effects, bits)
            if image is not None and image != state:
                out.append(implication(state, image, source="transition-model",
                                       transition=t.name))
    for verdict in (houdini_result.refuted if houdini_result else ()):
        # Only plain cell names become state entries. The Karr lane also names the
        # SUM it pinned (`a + b`) in its witness, which is the evidence a reader
        # wants and is not a storage cell; carrying it here would put a derived
        # quantity into a state the learner then reasons about as a variable.
        state = {name: value for name, value in
                 ((k, _cell_value(v)) for k, v in verdict.counterexample.items()
                  if _CELL_NAME_RE.match(str(k)))
                 if value is not None}
        if state:
            out.append(negative(state, source="houdini-refutation",
                                violates=verdict.expression))
    for replayed in exploit_states or ():
        numeric = _numeric(replayed)
        if numeric:
            out.append(negative(numeric, source="p6-exploit-replay"))
    # Deduplicated with order preserved: the same state logged twice is one
    # observation, and the learner's distinct-state guard has to see it that way.
    return tuple(dict.fromkeys(out))


def _concrete_image(
    state: Mapping[str, int], effects: Sequence[Effect], bits: int,
) -> dict[str, int] | None:
    """*effects* applied to a concrete state — the exact successor, no abstraction.

    A cell the state does not carry stays absent: the successor is unknown there,
    and inventing a zero would fabricate an implication pair the trace never
    supported.

    None when a cell would leave ``uint<bits>``. Under checked arithmetic that
    execution **reverts**, so it has no post-state and there is no implication
    pair to learn from. Without this the learner was handed states like
    ``locked = -10`` as *reachable* and widened its positive set around an
    execution the EVM would have rolled back, which is a fabricated positive and
    the worst kind of example an ICE loop can be fed.
    """
    limit = (1 << bits) - 1
    out = dict(state)
    for effect in effects:
        if effect.kind == FORGET:
            out.pop(effect.target, None)
        elif effect.kind == ASSIGN_CONST:
            out[effect.target] = effect.value
        elif effect.kind == ASSIGN:
            source = out.get(effect.source)
            if source is None:
                out.pop(effect.target, None)
            else:
                out[effect.target] = source + effect.value
        elif effect.kind == SHIFT:
            if effect.target in out:
                out[effect.target] += effect.value
    return None if any(not 0 <= value <= limit for value in out.values()) else out


# ── The learner: the strongest conjunction consistent with the positives ─────


def _point_store(state: Mapping[str, int]) -> dict[str, Interval]:
    return {name: Interval(value, value) for name, value in state.items()}


def _parse(expression: str, *, id: str = "") -> Candidate | None:
    """*expression* in whichever of the two readings takes it."""
    return (parse_candidate(expression, id=id)
            or parse_affine_candidate(expression, id=id))


def _outcome(cand: Candidate, state: Mapping[str, int]) -> str:
    """*cand* evaluated on a concrete state — exact, since every cell is a point."""
    return cand.check(_point_store(state), IntervalDomain())


def _hypothesis(positives: Sequence[Mapping[str, int]]) -> list[str]:
    """The strongest conjunction of learnable relations that holds on *positives*.

    The space is the mined-relation set (bounds, orderings, conservation,
    differences) plus the octagon's sum bounds. Those are the fragments the
    filter's domains can then *decide*, which is the property the space has to
    have: learning an atom no teacher can check would produce an ``Aux`` that
    could never be discharged.

    Under two distinct states nothing is learned. Over a single state every pair
    sums to a constant and every variable equals itself, so the "hypothesis"
    would be a description of the sample set. ``invariant_synth`` already refuses
    there and this inherits the refusal rather than restating it.
    """
    return list(_learn(tuple(tuple(sorted(s.items())) for s in positives)))


@lru_cache(maxsize=64)
def _learn(states: tuple[tuple[tuple[str, int], ...], ...]) -> tuple[str, ...]:
    """:func:`_hypothesis` over a hashable positive set, memoized.

    Mining is O(samples x variables^3) — ``orderings`` and ``differences`` each
    close a DBM per sample — and :func:`strengthen_unknown` asks for the *same*
    round-one hypothesis once per property it tries. Recomputing it was the
    single largest cost in the loop and it is a pure function of the positive
    set, so a small bounded cache removes the repetition without changing an
    answer.
    """
    from audit_core.logic.absint.invariant_synth import mine
    from audit_core.logic.absint.octagon import (
        MAX_PACK_VARIABLES,
        OctagonDomain,
        derive_sum_bounds,
    )

    samples = [dict(state) for state in states]
    mined = mine(samples)
    atoms: list[str] = [] if mined.status != "mined" else [
        inv.predicate for inv in mined.invariants]
    names = sorted({name for s in samples for name in s})
    if mined.status == "mined" and 2 <= len(names) <= MAX_PACK_VARIABLES:
        dom = OctagonDomain(names)
        state = dom.from_samples(samples)
        if not state.is_empty:
            atoms.extend(bound.predicate for bound in derive_sum_bounds(state, dom))
    out: dict[str, None] = {}
    for atom in atoms:
        # Only an atom the teacher can read is worth proposing. A monotonicity
        # relation ("v is non-decreasing") is a statement about a trace, not a
        # state predicate, and has no reading in any of these domains.
        if _parse(atom) is not None:
            out.setdefault(atom, None)
    return tuple(out)


# ── The result ───────────────────────────────────────────────────────────────


@dataclass(frozen=True, slots=True)
class IceResult:
    """One ICE synthesis: the strengthening it found, and every limit it hit.

    ``verified`` is the whole contract. It is True only when the teacher closed
    the loop *and* the property held on every observed state *and* every
    transition was in the closed fragment *and* no transition can wrap out of
    ``uint<bits>`` over the observed envelope *and* no known-bad state survives
    the result. Any one of those failing leaves a candidate for the fuzz lane,
    which is the honest degradation and is what stops an invariant of an
    abstraction from travelling as an invariant of the contract.

    What ``verified`` does **not** mean: established from deployment. Initiation
    is checked on the states the pipeline observed, so the claim is "inductive
    over the closed fragment, and true everywhere we looked". That is a real
    result and it is not invariance, and the notes say so rather than letting the
    distinction go unstated.
    """

    target: str = ""
    strengthening: tuple[str, ...] = ()
    verified: bool = False
    rounds: int = 0
    positives: int = 0
    negatives: int = 0
    implications: int = 0
    learned_from: tuple[str, ...] = ()
    result: HoudiniResult = field(default_factory=HoudiniResult)
    out_of_fragment: tuple[str, ...] = ()
    wraparound: tuple[str, ...] = ()
    admitted: tuple[str, ...] = ()
    #: Whether the property held on every positive example. False is a *concrete*
    #: refutation, which is stronger evidence than the teacher's abstract one.
    initiation: bool = True
    counterexample: tuple[tuple[str, int], ...] = ()
    status: str = "run"  # run | skipped
    skippedReason: str = ""

    @property
    def converged(self) -> bool:
        """Whether the teacher proved ``P ∧ Aux`` inductive over the fragment."""
        return self.initiation and any(
            v.verdict == PROVEN and v.expression == self.target
            for v in self.result.verdicts)

    @property
    def refuted(self) -> bool:
        """Whether ``P`` was shown false outright — concretely, or by the teacher."""
        return not self.initiation or any(
            v.verdict == REFUTED and v.expression == self.target
            for v in self.result.verdicts)

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"ice synthesis not run: {self.skippedReason}"
        if not self.initiation:
            head = (f"ice refuted {self.target} on an observed state "
                    f"({_render(self.counterexample)}): the property is false "
                    "where the pipeline actually looked, so no strengthening can "
                    "make it an invariant")
        elif self.refuted:
            head = (f"ice refuted {self.target}: the abstract post-image escapes "
                    "it whatever it is conjoined with, so this is a p6 lead to "
                    "confirm dynamically rather than a property to strengthen")
        elif self.converged:
            head = (f"ice strengthened {self.target} with "
                    f"{len(self.strengthening)} conjunct(s): "
                    f"{', '.join(self.strengthening) or 'none needed'}")
        else:
            head = (f"ice did not converge on {self.target}: the hypothesis "
                    "space could not supply a strengthening the teacher accepts, "
                    "so it stays a fuzz target")
        head += (f"; learned from {self.positives} positive, {self.negatives} "
                 f"negative and {self.implications} implication example(s) over "
                 f"{self.rounds} round(s)")
        if self.out_of_fragment:
            head += ("; out of the closed fragment and therefore not checked: "
                     f"{', '.join(self.out_of_fragment)}")
        if self.wraparound:
            head += ("; arithmetic that can leave the word size over the observed "
                     f"envelope: {', '.join(self.wraparound)}")
        if self.admitted:
            head += ("; still admits a known-bad state from "
                     f"{', '.join(self.admitted)}")
        if self.verified:
            head += ("; verified means inductive over the closed fragment and "
                     "true on every observed state, which is not the same as "
                     "established from deployment")
        else:
            head += ("; not verified, so every conjunct stays a candidate for the "
                     "fuzz lane")
        return head

    def seeds(self) -> list[dict]:
        """The strengthening as candidate seeds for the Houdini pool (#3083 shape).

        ``verified`` mirrors :attr:`verified` exactly. A conjunct from an
        unconverged, out-of-fragment or wrap-unsafe run leaves as
        ``verified: False`` and travels as a fuzz target, because a checker did
        not establish it.
        """
        return [
            {
                "invariant": predicate,
                "kind": "inductive-strengthening",
                "source": "ice",
                "verified": self.verified,
                "confidence": "high" if self.verified else "low",
                "strengthens": self.target,
            }
            for predicate in self.strengthening
        ]

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "property": self.target,
            "strengthening": list(self.strengthening),
            "verified": self.verified,
            "converged": self.converged,
            "refuted": self.refuted,
            "rounds": self.rounds,
            "examples": {
                "positive": self.positives,
                "negative": self.negatives,
                "implication": self.implications,
                "sources": list(self.learned_from),
            },
            "initiation": self.initiation,
            "counterexample": dict(self.counterexample),
            "outOfFragment": list(self.out_of_fragment),
            "wraparound": list(self.wraparound),
            "admitted": list(self.admitted),
            "teacher": self.result.to_dict(),
            "candidates": self.seeds(),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


# ── The loop ─────────────────────────────────────────────────────────────────


def _fragment(
    transitions: Sequence[Transition],
) -> tuple[list[Transition], list[str]]:
    """Split *transitions* into the closed fragment and what is outside it."""
    closed: list[Transition] = []
    outside: list[str] = []
    for t in transitions:
        if t.external_calls:
            outside.append(f"{t.name} (calls {', '.join(sorted(t.external_calls))})")
        else:
            closed.append(t)
    return closed, outside


def _envelope(states: Sequence[Mapping[str, int]]) -> dict[str, Interval]:
    """The interval hull of the observed states — the range everything is judged in."""
    bounds: dict[str, tuple[int, int]] = {}
    for state in states:
        for name, value in state.items():
            low, high = bounds.get(name, (value, value))
            bounds[name] = (min(low, value), max(high, value))
    return {name: Interval(low, high) for name, (low, high) in bounds.items()}


def _wrapping(
    transitions: Sequence[Transition],
    envelope: Store,
    bits: int,
) -> list[str]:
    """Transitions whose image of *envelope* can leave ``uint<bits>`` (#3357).

    The effect vocabulary is exact over ℤ, which is only the right reading while
    the arithmetic cannot wrap. Checking the image of the *observed* envelope is
    the "restricted to a proven-non-wrapping range" half of the wraparound
    obligation: inside that range the ℤ semantics is the machine semantics, and a
    transition that leaves it makes the whole learned relation unsafe to mark
    verified.
    """
    dom = IntervalDomain(bits)
    out: list[str] = []
    for t in transitions:
        if not t.effects:
            continue
        image = apply_effects(envelope, t.effects, dom)
        escaping = sorted(name for name, cell in image.items()
                          if not cell.is_empty and (cell.lo < 0 or cell.hi > dom.max))
        if escaping:
            out.append(f"{t.name} moves {', '.join(escaping)} outside uint{bits}")
    return out


def _teacher(
    property_expression: str,
    atoms: Sequence[str],
    transitions: Sequence[Transition],
) -> HoudiniResult:
    """Ask whether ``P ∧ Aux`` is inductive, and which conjuncts survive.

    Houdini's greatest-inductive-subset fixpoint *is* the teacher's answer to an
    implication counterexample: a conjunct a post-image falsifies is dropped, and
    what remains is mutually inductive. Running the property inside the pool
    rather than beside it is what makes the answer about ``P ∧ Aux`` and not about
    ``Aux`` alone.

    No ``init`` is passed, deliberately. Houdini assumes the initial abstraction
    *in the pre-state*, which turns its question from "is this inductive?" into
    "does it survive one step from the initial envelope?" — a weaker claim, and
    the wrong one for a synthesiser whose whole output is an inductiveness
    argument. Worse, the envelope is an interval store, so a relational property
    can never be *established* in it and every candidate ICE exists to strengthen
    left the pool before the loop even ran. Initiation is checked instead where it
    is exact: on the concrete positive states (:func:`_initiation`).
    """
    pool: list[Candidate] = []
    prop = _parse(property_expression, id="ice-property")
    if prop is not None:
        pool.append(prop)
    for i, atom in enumerate(atoms):
        cand = _parse(atom, id=f"ice-aux-{i + 1:03d}")
        if cand is not None:
            pool.append(cand)
    return houdini(pool, transitions)


def _initiation(
    prop: Candidate, positives: Sequence[Mapping[str, int]],
) -> dict[str, int] | None:
    """The first observed state the property is false on, or None.

    Exact, because every cell of a concrete state is a point interval. A state
    that merely leaves the property *undecided* — one missing a cell the property
    mentions — is not a counterexample and is skipped: the pipeline logged less
    than the property needs, which says nothing about the property.
    """
    for state in positives:
        if _outcome(prop, state) == VIOLATED:
            return dict(state)
    return None


def _render(state: Sequence[tuple[str, int]]) -> str:
    return ", ".join(f"{name}={value}" for name, value in state) or "no cells"


def synthesize(
    property_expression: str,
    transitions: Sequence[Transition],
    examples: Sequence[Example],
    *,
    max_rounds: int = _MAX_ROUNDS,
    bits: int = 256,
) -> IceResult:
    """Learn an inductive strengthening ``Aux`` for *property_expression* (#3357).

    Returns an :class:`IceResult` whose :attr:`~IceResult.strengthening` is the
    conjunction that, together with the property, the teacher proved inductive
    over the closed fragment. Every refusal path is a recorded status rather than
    an exception: this runs inside a p5 lane and a synthesiser that raised would
    take the lane with it.
    """
    prop = _parse(property_expression)
    if prop is None:
        return IceResult(target=str(property_expression or ""), status="skipped",
                         skippedReason=_NO_PROPERTY)
    if not transitions:
        return IceResult(target=prop.expression, status="skipped",
                         skippedReason=_NO_TRANSITIONS)
    closed, outside = _fragment(transitions)
    if not closed:
        return IceResult(target=prop.expression, out_of_fragment=tuple(outside),
                         status="skipped", skippedReason=_NO_CLOSED)

    positives = _distinct([e.mapping for e in examples if e.kind == POSITIVE])
    negatives = [e for e in examples if e.kind == NEGATIVE]
    implications = [e for e in examples if e.kind == IMPLICATION]
    sources = tuple(sorted({e.source for e in examples if e.source}))
    if len(positives) < 2:
        return IceResult(
            target=prop.expression, positives=len(positives),
            negatives=len(negatives), implications=len(implications),
            learned_from=sources, out_of_fragment=tuple(outside),
            status="skipped", skippedReason=_STARVED)

    atoms: list[str] = []
    rounds = 0
    while rounds < max_rounds:
        rounds += 1
        atoms = [atom for atom in _hypothesis(positives)
                 if atom != prop.expression]
        grown = _implication_repair(atoms, implications, positives)
        if not grown:
            break
        positives = grown

    # Initiation before preservation. A property already false on a state the
    # pipeline observed is not a property to strengthen, and reporting it as
    # "the hypothesis space fell short" would send an auditor looking for a
    # missing Aux instead of at the concrete counterexample in front of them.
    broken = _initiation(prop, positives)
    if broken is not None:
        return IceResult(
            target=prop.expression, rounds=rounds, positives=len(positives),
            negatives=len(negatives), implications=len(implications),
            learned_from=sources, out_of_fragment=tuple(outside),
            initiation=False, counterexample=tuple(sorted(broken.items())))

    result = _teacher(prop.expression, atoms, closed)
    survivors = tuple(
        v.expression for v in result.verdicts
        if v.verdict == PROVEN and v.expression != prop.expression)
    converged = any(v.verdict == PROVEN and v.expression == prop.expression
                    for v in result.verdicts)
    admitted = _admitted(prop, survivors, negatives) if converged else ()
    wraparound = tuple(_wrapping(closed, _envelope(positives), bits))
    return IceResult(
        target=prop.expression,
        strengthening=survivors if converged else (),
        verified=bool(converged and not outside and not wraparound and not admitted),
        rounds=rounds, positives=len(positives), negatives=len(negatives),
        implications=len(implications), learned_from=sources, result=result,
        out_of_fragment=tuple(outside), wraparound=wraparound, admitted=admitted)


def _distinct(states: Iterable[Mapping[str, int]]) -> list[dict[str, int]]:
    """*states* deduplicated, order preserved. Repeating a state is one observation."""
    seen: dict[tuple, dict[str, int]] = {}
    for state in states:
        if state:
            seen.setdefault(tuple(sorted(state.items())), dict(state))
    return list(seen.values())


def _implication_repair(
    atoms: Sequence[str],
    implications: Sequence[Example],
    positives: Sequence[Mapping[str, int]],
) -> list[dict[str, int]] | None:
    """The positive set widened by every implication the hypothesis breaks.

    An implication pair whose *pre* state satisfies the hypothesis proves the
    *post* state is reachable from a state the hypothesis admits. If the
    hypothesis then rejects the post state, the hypothesis is not inductive and
    the concrete witness says which state it wrongly excluded — so that state
    becomes positive and the next round learns a weaker, and this time inductive,
    conjunction. None means nothing to repair.
    """
    parsed = [c for c in (_parse(atom) for atom in atoms) if c is not None]
    if not parsed:
        return None
    known = {tuple(sorted(state.items())) for state in positives}
    grown: list[dict[str, int]] = [dict(state) for state in positives]
    for pair in implications:
        pre, post = pair.mapping, pair.successor_mapping
        if not post or tuple(sorted(post.items())) in known:
            continue
        if any(_outcome(c, pre) != HOLDS for c in parsed):
            continue  # the hypothesis says nothing about this pre state
        if not any(_outcome(c, post) == VIOLATED for c in parsed):
            continue  # preserved, so the pair is not a counterexample
        known.add(tuple(sorted(post.items())))
        grown.append(post)
    return grown if len(grown) > len(positives) else None


def _admitted(
    prop: Candidate,
    strengthening: Sequence[str],
    negatives: Sequence[Example],
) -> tuple[str, ...]:
    """Known-bad states the learned ``P ∧ Aux`` still lets through.

    Only a negative that is bad *for this property* counts. A state that violates
    some other candidate is not thereby a state ``P`` must exclude, and treating
    it as one would reject a correct strengthening on evidence about a different
    predicate.
    """
    conjuncts = [prop, *(c for c in (_parse(a) for a in strengthening)
                         if c is not None)]
    out: dict[str, None] = {}
    for example in negatives:
        if example.violates and example.violates != prop.expression:
            continue
        state = example.mapping
        if all(_outcome(c, state) == HOLDS for c in conjuncts):
            out.setdefault(example.source or "an unattributed negative example", None)
    return tuple(out)


# ── Wiring: back into the Houdini candidate pool ─────────────────────────────


@dataclass(frozen=True, slots=True)
class IceRun:
    """One ICE pass over a Houdini pool, and the pool re-filtered with the Aux.

    ``before`` and ``after`` are the same pool through the same filter, differing
    only in what ICE added. That is the measurement the issue asks for: a
    candidate Houdini left ``unknown`` becomes ``proven`` once the strengthening
    it needed is in the pool with it.
    """

    before: HoudiniResult = field(default_factory=HoudiniResult)
    after: HoudiniResult = field(default_factory=HoudiniResult)
    results: tuple[IceResult, ...] = ()
    status: str = "run"  # run | skipped
    skippedReason: str = ""

    @property
    def strengthened(self) -> tuple[str, ...]:
        """The properties ICE closed the loop on."""
        return tuple(r.target for r in self.results if r.converged)

    def seeds(self) -> list[dict]:
        out: list[dict] = []
        for result in self.results:
            out.extend(result.seeds())
        return out

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"ice pass not run: {self.skippedReason}"
        return (
            f"ice tried {len(self.results)} propert(ies) Houdini left unknown and "
            f"strengthened {len(self.strengthened)}; the pool went from "
            f"{len(self.before.proven)} to {len(self.after.proven)} proven and "
            f"from {len(self.before.unknown)} to {len(self.after.unknown)} in the "
            "fuzz queue")

    def to_dict(self) -> dict:
        out = {
            "status": self.status,
            "strengthened": list(self.strengthened),
            "properties": [r.to_dict() for r in self.results],
            "candidates": self.seeds(),
            "before": self.before.to_dict(),
            "after": self.after.to_dict(),
            "notes": self.notes,
        }
        if self.skippedReason:
            out["skippedReason"] = self.skippedReason
        return out


def strengthen_unknown(
    pool: Sequence[Mapping],
    transitions: Sequence[Transition],
    examples: Sequence[Example],
    *,
    max_properties: int = _MAX_PROPERTIES,
    max_rounds: int = _MAX_ROUNDS,
    bits: int = 256,
) -> IceRun:
    """Run ICE on every candidate Houdini left ``unknown``, then re-filter (#3357).

    This is the wiring the generator needs to be worth anything: the filter says
    which properties it could not discharge, ICE tries to synthesise the missing
    ``Aux`` for each, and the strengthening goes back into the *same* pool so the
    filter can re-decide with it. A property whose loop does not close leaves the
    pool exactly as it arrived — an unconverged run never removes a fuzz target.

    Neither filter run is given an initial abstraction, and that matches what ICE
    claims: pure inductiveness from the teacher, initiation checked concretely
    against the positive examples (see :func:`_teacher`). Handing Houdini the
    interval envelope here would let the *before* run prove a candidate from one
    step out of the sampled box and hide the strengthening's contribution behind
    it.
    """
    before = filter_candidates(pool, transitions)
    if before.status != "run":
        return IceRun(before=before, after=before, status="skipped",
                      skippedReason=before.skipped_reason)
    targets = [v.expression for v in before.unknown if v.expression][:max_properties]
    if not targets:
        return IceRun(
            before=before, after=before, status="skipped",
            skippedReason=("no candidate landed unknown, so there is no property "
                           "for a strengthening to help"))
    results = tuple(
        synthesize(target, transitions, examples, max_rounds=max_rounds, bits=bits)
        for target in targets)
    extra = [seed for result in results for seed in result.seeds()]
    after = filter_candidates([*pool, *extra], transitions) if extra else before
    return IceRun(before=before, after=after, results=results)
