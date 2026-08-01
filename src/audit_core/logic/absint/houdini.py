"""Houdini — the inductiveness filter over the candidate invariant pool (#3093).

audit-core generates candidate invariants from four independent sources — the
``invariant_library`` templates, ``derive_invariants``' Datalog rules, p2
reasoning via ``add_untested_invariant``, and dynamic mining — and discharges
almost none of them. ``invariant_discharge`` (#2014) is the only filter and by
design "does not reconstruct function bodies": it abstracts every opaque call
term as a fresh non-negative real, which catches tautologies and vacuities but
cannot decide any property whose truth depends on the transition semantics. So
every real candidate went to p5 as a fuzz target and the harness was as large as
the candidate pool.

This uses abstract interpretation for what it is best at here — *filtering*, not
generating. Given the abstract post-image of a transition it checks whether a
candidate is inductive (``I ∧ transition ⟹ I'``) and splits the pool three ways:

- **proven** — inductive relative to the survivors; drop it from the harness
- **refuted** — the abstract post-image escapes ``I``, with a counterexample
  state; a p6 lead. An over-approximating domain cannot witness a *concrete*
  violation, so a refutation is a lead to confirm dynamically, never a finding.
- **unknown** — the domain cannot decide; *this* is the fuzz queue

The algorithm is **Houdini**: start with the whole candidate set as one
conjunction and repeatedly drop every conjunct that is not inductive relative to
the survivors, until the remainder is mutually inductive. That fixpoint is the
strongest inductive subset of the candidates, which is what makes a large, cheap,
partly-wrong pool useful — a candidate that is not inductive alone is frequently
inductive in the presence of the others, and a one-at-a-time check would discard
it.

Nothing here guesses. A candidate the domain cannot express, a transition whose
post-image cannot be computed, an abstract state that collapses to ⊥, and a run
with no transition abstraction at all all yield ``unknown``: a filter that could
not run must never read as a discharged pool. The only domain contact points are
:meth:`Candidate.check` / :meth:`Candidate.assume`, so the affine (#3098) and
zone (#3099) domains slot in without touching the loop.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace

from audit_core.logic.absint.interval import Interval, IntervalDomain

#: An abstract state: one abstract value per named storage cell. A cell that is
#: absent from the store is ⊤ (nothing is known about it), never ⊥.
Store = Mapping[str, Interval]

# Three-way split of the candidate pool.
PROVEN = "proven"
REFUTED = "refuted"
UNKNOWN = "unknown"

# Outcome of checking one candidate against one abstract state.
HOLDS = "holds"
VIOLATED = "violated"
UNDECIDED = "undecided"

_NO_TRANSITIONS = (
    "no transition abstraction supplied, so inductiveness was never checked")
_UNPARSED = (
    "not expressible in the interval domain. The domain's inability to read a "
    "candidate says nothing about its truth")

# Longest-first: `<=` must win over `<` at the same index.
_OPS = ("<=", ">=", "==", "<", ">")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*$")
_INT_RE = re.compile(r"^-?\d+$")

#: Assumption passes per round. Assuming `a <= b` can tighten `b`, which can then
#: tighten `c` through another candidate; a handful of passes reaches the
#: reduced product in practice and bounds the work regardless.
_MAX_REDUCTION_PASSES = 4


def _normalize(name: str) -> str:
    """``totalSupply()`` and ``totalSupply`` name the same abstract cell."""
    name = name.strip()
    return name[:-2].strip() if name.endswith("()") else name


def _cell(store: Store, name: str, dom: IntervalDomain) -> Interval:
    """The abstract value of *name* — an absent cell is ⊤, never ⊥.

    A store that does not mention a variable knows nothing about it; reading a
    missing cell as ⊥ would make every candidate over it hold vacuously.
    """
    value = store.get(name)
    return dom.top() if value is None else value


@dataclass(frozen=True, slots=True)
class Candidate:
    """A candidate invariant parsed into the interval domain.

    Only the comparison fragment is representable: ``var op var`` and
    ``var op literal`` over ``<= >= == < >``. Everything else is withheld by
    :func:`parse_candidate` rather than approximated.
    """

    id: str
    expression: str
    left: str
    op: str
    right: str
    right_is_const: bool
    constant: int = 0

    def variables(self) -> tuple[str, ...]:
        return (self.left,) if self.right_is_const else (self.left, self.right)

    def _operands(self, store: Store, dom: IntervalDomain) -> tuple[Interval, Interval]:
        left = _cell(store, self.left, dom)
        right = (dom.const(self.constant) if self.right_is_const
                 else _cell(store, self.right, dom))
        return left, right

    def check(self, store: Store, dom: IntervalDomain) -> str:
        """``holds`` / ``violated`` / ``undecided`` for *store*."""
        left, right = self._operands(store, dom)
        if left.is_empty or right.is_empty:
            # A ⊥ cell means the abstract state is unreachable, under which every
            # candidate holds vacuously. Counting that as a proof would let one
            # degenerate transition abstraction discharge the entire pool, so the
            # verdict is withheld instead — empty ≠ clean. (#3093)
            return UNDECIDED
        return self._decide(left, right)

    def _decide(self, a: Interval, b: Interval) -> str:
        op = self.op
        if op == "<=":
            if a.hi <= b.lo:
                return HOLDS
            if a.lo > b.hi:
                return VIOLATED
        elif op == "<":
            if a.hi < b.lo:
                return HOLDS
            if a.lo >= b.hi:
                return VIOLATED
        elif op == ">=":
            if a.lo >= b.hi:
                return HOLDS
            if a.hi < b.lo:
                return VIOLATED
        elif op == ">":
            if a.lo > b.hi:
                return HOLDS
            if a.hi <= b.lo:
                return VIOLATED
        elif op == "==":
            if a.lo == a.hi == b.lo == b.hi:
                return HOLDS
            if a.hi < b.lo or b.hi < a.lo:
                return VIOLATED
        return UNDECIDED

    def assume(self, store: dict[str, Interval], dom: IntervalDomain) -> None:
        """Refine *store* in place with the states this candidate admits.

        This is the ``I`` of ``I ∧ transition ⟹ I'`` — the pre-state a candidate
        is checked against is the one where every survivor already holds, which
        is where the mutual formulation gets its strength.
        """
        a, b = self._operands(store, dom)
        op = self.op
        if op in ("<=", "<"):
            ceiling = b.hi if op == "<=" else b.hi - 1
            store[self.left] = Interval(a.lo, min(a.hi, ceiling))
            if not self.right_is_const:
                store[self.right] = Interval(
                    max(b.lo, a.lo if op == "<=" else a.lo + 1), b.hi)
        elif op in (">=", ">"):
            floor = b.lo if op == ">=" else b.lo + 1
            store[self.left] = Interval(max(a.lo, floor), a.hi)
            if not self.right_is_const:
                store[self.right] = Interval(
                    b.lo, min(b.hi, a.hi if op == ">=" else a.hi - 1))
        else:  # ==  → both cells meet
            met = Interval(max(a.lo, b.lo), min(a.hi, b.hi))
            store[self.left] = met
            if not self.right_is_const:
                store[self.right] = met


def parse_candidate(expression: str, *, id: str = "") -> Candidate | None:
    """Parse a candidate into the interval fragment, or None when it does not fit.

    A product (``reserve0() * reserve1() >= kLast()``), a conjunction, or a call
    with arguments is *not* approximated — an unrepresentable candidate is
    ``unknown`` downstream, which keeps it in the fuzz queue where it belongs.
    """
    split = _split(expression or "")
    if split is None:
        return None
    left_s, op, right_s = split
    left = _normalize(left_s)
    right = _normalize(right_s)
    if not _IDENT_RE.match(left):
        return None
    if _INT_RE.match(right):
        return Candidate(id=id, expression=expression.strip(), left=left, op=op,
                         right=right, right_is_const=True, constant=int(right))
    if not _IDENT_RE.match(right):
        return None
    return Candidate(id=id, expression=expression.strip(), left=left, op=op,
                     right=right, right_is_const=False)


def _split(expression: str) -> tuple[str, str, str] | None:
    """Split on the first comparison operator; None when there is none."""
    for i in range(len(expression)):
        for op in _OPS:
            if expression.startswith(op, i):
                return expression[:i], op, expression[i + len(op):]
    return None


@dataclass(frozen=True, slots=True)
class Transition:
    """One abstract transition: a named function's post-image over the store."""

    name: str
    post: Callable[[Store], Store]


def havoc_transition(name: str, writes: Iterable[str]) -> Transition:
    """The coarse single-function abstraction: written cells become ⊤ (#3093).

    Sound and buildable from the storage-write facts p1/p3 already extract, so
    the filter is useful before the storage-transition relation (#3096) lands: a
    candidate over cells no function writes is inductive, and one over a written
    cell stays in the fuzz queue rather than being guessed either way.
    """
    written = frozenset(_normalize(w) for w in writes)
    return Transition(
        name=name,
        post=lambda store: {k: v for k, v in store.items() if k not in written})


@dataclass(frozen=True, slots=True)
class Verdict:
    """Where one candidate landed, and why."""

    id: str
    expression: str
    verdict: str
    reason: str
    transition: str = ""
    counterexample: dict[str, str] = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "expression": self.expression,
            "verdict": self.verdict,
            "reason": self.reason,
            "transition": self.transition,
            "counterexample": dict(self.counterexample),
        }


@dataclass(frozen=True, slots=True)
class HoudiniResult:
    """The three-way split of a candidate pool, plus how the run went."""

    verdicts: tuple[Verdict, ...] = ()
    rounds: int = 0
    transitions: int = 0
    status: str = "run"
    skipped_reason: str = ""
    initiation_checked: bool = False
    degraded: tuple[str, ...] = ()

    def _of(self, verdict: str) -> tuple[Verdict, ...]:
        return tuple(v for v in self.verdicts if v.verdict == verdict)

    @property
    def proven(self) -> tuple[Verdict, ...]:
        return self._of(PROVEN)

    @property
    def refuted(self) -> tuple[Verdict, ...]:
        return self._of(REFUTED)

    @property
    def unknown(self) -> tuple[Verdict, ...]:
        return self._of(UNKNOWN)

    @property
    def fuzz_queue(self) -> tuple[str, ...]:
        """The residue that still needs a harness — the unknown set *is* the queue."""
        return tuple(v.expression for v in self.unknown)

    @property
    def notes(self) -> str:
        if self.status != "run":
            return f"houdini not run: {self.skipped_reason}"
        note = (
            f"houdini over {self.transitions} transition(s) in {self.rounds} round(s): "
            f"{len(self.proven)} proven inductive (dropped from the harness), "
            f"{len(self.refuted)} refuted with an abstract counterexample, "
            f"{len(self.unknown)} unknown (the fuzz queue)")
        if not self.initiation_checked:
            note += ("; initiation not checked (no initial state supplied), so "
                     "'proven' means inductive, not established from deployment")
        if self.degraded:
            note += (f"; {len(self.degraded)} transition abstraction(s) could not be "
                     f"evaluated and were treated as ⊤: {', '.join(self.degraded)}")
        return note

    def to_dict(self) -> dict:
        """The split as an artifact block for the p5 payload."""
        out = {
            "status": self.status,
            "candidatesConsidered": len(self.verdicts),
            "proven": len(self.proven),
            "refuted": len(self.refuted),
            "unknown": len(self.unknown),
            "rounds": self.rounds,
            "transitions": self.transitions,
            "initiationChecked": self.initiation_checked,
            "fuzzQueue": list(self.fuzz_queue),
            "verdicts": [v.to_dict() for v in self.verdicts],
            "notes": self.notes,
        }
        if self.skipped_reason:
            out["skippedReason"] = self.skipped_reason
        if self.degraded:
            out["degraded"] = list(self.degraded)
        return out


def _post_image(t: Transition, pre: Store) -> tuple[dict[str, Interval], bool]:
    """The abstract post-image of *t*, and whether it could be computed.

    A transition abstraction that raises degrades to the all-⊤ store — under
    which nothing is decidable — instead of aborting the run: a filter that
    cannot evaluate a transition must not go on to prove the candidates that
    transition would have broken.
    """
    try:
        post = dict(t.post(dict(pre)))
    except Exception:
        return {}, False
    return {k: v for k, v in post.items() if isinstance(v, Interval)}, True


def _witness(c: Candidate, store: Store, dom: IntervalDomain) -> dict[str, str]:
    """The abstract counterexample state, restricted to the candidate's cells."""
    return {name: str(_cell(store, name, dom)) for name in c.variables()}


def _assume_all(
    cands: Sequence[Candidate],
    live: set[int],
    dom: IntervalDomain,
    init: Store | None,
) -> dict[str, Interval]:
    """The pre-state in which every live candidate holds."""
    store: dict[str, Interval] = dict(init) if init is not None else {}
    for _ in range(_MAX_REDUCTION_PASSES):
        before = dict(store)
        for k in sorted(live):
            cands[k].assume(store, dom)
        if store == before:
            break
    return store


def _diagnose(
    c: Candidate,
    trans: Sequence[Transition],
    final_pre: Store,
    dom: IntervalDomain,
) -> Verdict:
    """Why a dropped candidate did not survive, judged against the final survivors.

    Re-checking after the fixpoint rather than at the round it fell out matters:
    a candidate dropped early was measured against assumptions that later
    disappeared, so an early failure is not evidence of anything.
    """
    pre = dict(final_pre)
    c.assume(pre, dom)
    undecided = ""
    unevaluated = ""
    for t in trans:
        post, ok = _post_image(t, pre)
        if not ok and not unevaluated:
            unevaluated = t.name
        outcome = c.check(post, dom)
        if outcome == VIOLATED:
            return Verdict(
                id=c.id, expression=c.expression, verdict=REFUTED,
                reason=(f"the abstract post-image of {t.name} escapes the candidate; "
                        "an over-approximation cannot witness a concrete state, so "
                        "this is a p6 lead to confirm dynamically, not a finding"),
                transition=t.name, counterexample=_witness(c, post, dom))
        if outcome == UNDECIDED and not undecided:
            undecided = t.name
    if unevaluated:
        reason = (f"the transition abstraction for {unevaluated} could not be "
                  "evaluated, so preservation was never checked")
    else:
        reason = (f"the interval domain cannot decide preservation across "
                  f"{undecided or 'the supplied transitions'}")
    return Verdict(id=c.id, expression=c.expression, verdict=UNKNOWN, reason=reason)


def houdini(
    candidates: Sequence[Candidate],
    transitions: Sequence[Transition],
    *,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
) -> HoudiniResult:
    """Drop every conjunct that is not inductive until the rest are mutually so.

    *init*, when given, is the abstract initial state: a candidate that does not
    already hold there is not an invariant however inductive it is, and assuming
    it would be unsound — so it leaves the pool before the loop starts. Without
    an *init* the survivors are inductive, not proven from deployment, and
    :attr:`HoudiniResult.notes` says exactly that.
    """
    dom = domain or IntervalDomain()
    cands = list(candidates)
    trans = list(transitions)
    if not trans:
        # No transition makes every candidate vacuously inductive. Reporting a
        # fully discharged pool there would be the loudest possible false green,
        # so the run is skipped instead. (#3093)
        return HoudiniResult(
            verdicts=tuple(Verdict(c.id, c.expression, UNKNOWN, _NO_TRANSITIONS)
                           for c in cands),
            status="skipped", skipped_reason=_NO_TRANSITIONS,
            initiation_checked=init is not None)

    fixed: dict[int, Verdict] = {}
    live = set(range(len(cands)))
    if init is not None:
        for k in sorted(live):
            c = cands[k]
            outcome = c.check(init, dom)
            if outcome == HOLDS:
                continue
            live.discard(k)
            fixed[k] = Verdict(
                id=c.id, expression=c.expression,
                verdict=REFUTED if outcome == VIOLATED else UNKNOWN,
                reason=("the initial state violates the candidate. It is not an "
                        "invariant of this protocol at all" if outcome == VIOLATED
                        else "the candidate cannot be established in the initial "
                             "state, so it cannot be assumed"),
                transition="<init>", counterexample=_witness(c, init, dom))

    rounds = 0
    degraded: set[str] = set()
    while True:
        rounds += 1
        pre = _assume_all(cands, live, dom, init)
        posts: list[dict[str, Interval]] = []
        for t in trans:
            post, ok = _post_image(t, pre)
            if not ok:
                degraded.add(t.name)
            posts.append(post)
        falsified = {k for k in live
                     if any(cands[k].check(p, dom) != HOLDS for p in posts)}
        if not falsified:
            break
        live -= falsified

    final_pre = _assume_all(cands, live, dom, init)
    verdicts: list[Verdict] = []
    for k, c in enumerate(cands):
        if k in fixed:
            verdicts.append(fixed[k])
        elif k in live:
            verdicts.append(Verdict(
                id=c.id, expression=c.expression, verdict=PROVEN,
                reason=(f"inductive relative to the {len(live)} mutually inductive "
                        "survivor(s), so no harness needed")))
        else:
            verdicts.append(_diagnose(c, trans, final_pre, dom))
    return HoudiniResult(
        verdicts=tuple(verdicts), rounds=rounds, transitions=len(trans),
        initiation_checked=init is not None, degraded=tuple(sorted(degraded)))


def filter_candidates(
    candidates: Sequence[Mapping],
    transitions: Sequence[Transition],
    *,
    domain: IntervalDomain | None = None,
    init: Store | None = None,
) -> HoudiniResult:
    """Split a raw candidate-invariant pool three ways (#3093).

    Reads the dict shapes the four candidate sources emit — ``expression``
    (``derive_invariants`` / ``invariant_library``), ``invariant``
    (``invariant_synth`` seeds, ``add_untested_invariant``) or ``predicate`` —
    so the pool can be filtered whatever produced it. A candidate the domain
    cannot parse is ``unknown``, never proven, and input order is preserved so
    the caller can zip the verdicts back onto its own records.
    """
    parsed: list[Candidate] = []
    unparsed: list[Verdict] = []
    order: list[tuple[bool, int]] = []  # (was_parsed, index into that list)
    for i, raw in enumerate(candidates):
        entry = raw if isinstance(raw, Mapping) else {}
        text = str(entry.get("expression") or entry.get("invariant")
                   or entry.get("predicate") or "").strip()
        ident = str(entry.get("id") or "") or f"cand-{i + 1}"
        cand = parse_candidate(text, id=ident) if text else None
        if cand is None:
            unparsed.append(Verdict(ident, text, UNKNOWN, _UNPARSED))
            order.append((False, len(unparsed) - 1))
        else:
            parsed.append(cand)
            order.append((True, len(parsed) - 1))
    result = houdini(parsed, transitions, domain=domain, init=init)
    merged = tuple(result.verdicts[i] if was_parsed else unparsed[i]
                   for was_parsed, i in order)
    return replace(result, verdicts=merged)
