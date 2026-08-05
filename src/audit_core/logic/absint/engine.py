"""Abstract-interpretation engine core — CFG fixpoint + widening (#2100).

audit-core has no *sound* analysis: every ``*_scan`` is a heuristic that can miss.
Abstract interpretation (Cousot) computes an over-approximation of all reachable
states, so "the analyzer says safe" can mean *proven* safe. This is the
dependency-free framework — the ``logic/datalog.py`` of the soundness track: an
abstract-domain (lattice) interface, a CFG, and a chaotic-iteration **fixpoint
with widening** that terminates even over loops of an infinite-height domain.

Widening is *delayed* and followed by a *narrowing* (descending) phase (#3090):
both are precision-only — they never turn a sound result unsound — and without
them a bounded loop, the shape Solidity is made of, kept the extremal bound
widening extrapolated to for the rest of the run.

Iteration follows Bourdoncle's *weak topological order* (#3091), so the result
depends on the shape of the graph and not on what its nodes happen to be called.
Branch guards refine the state along the edge they guard (#3087) — in Solidity
the invariant surface *is* the guards (``require(amount <= balance)``), so an
engine that could not narrow a variable on the taken edge of a ``require``
analysed every guarded value at full range and proved nothing.

Above that intra-procedural core sits a **transition-system layer** (#3096):
:class:`EnvironmentLattice`, :class:`StorageTransition` and
:func:`contract_fixpoint`. A CFG fixpoint from one start node yields facts about
values inside one function body — it is not, and cannot become, a *contract*
invariant. A contract is a transition system whose state is storage and whose
transitions are its ``external`` / ``public`` entry points, called by an adversary
in any order any number of times; the property preserved by every transition from
every reachable state is a fixpoint over *storage*, joining the post-images of
all entry points. The CFG engine stays exactly as it is and becomes the inner
loop that computes one transition's post-image.

Concrete domains (intervals #2103, a relational domain #2104) plug into
:class:`Lattice`; the engine here is domain-agnostic.
"""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from math import inf
from typing import Generic, Protocol, TypeVar

A = TypeVar("A")


class Lattice(Protocol[A]):
    """An abstract domain: a lattice with widening *and* narrowing."""

    def bottom(self) -> A:
        """The least element (no information / unreachable)."""

    def join(self, x: A, y: A) -> A:
        """Least upper bound — merge information from two paths."""

    def leq(self, x: A, y: A) -> bool:
        """The partial order: is *x* at most as precise-general as *y*?"""

    def widen(self, old: A, new: A) -> A:
        """Widening — accelerates to a post-fixpoint so loops converge.

        A domain of finite height may return ``join(old, new)``; an
        infinite-height domain (intervals) must extrapolate to terminate.
        """

    def narrow(self, old: A, new: A) -> A:
        """Narrowing — the descending companion of :meth:`widen` (#3090).

        Widening extrapolates a growing bound straight to an extreme, so a
        counter that provably stays in ``[0, 100]`` becomes ``[0, 2^256 - 1]``;
        with no descending phase it *stays* there and every loop-carried value
        reads as unknown. ``narrow(old, new)`` re-tightens a widened *old*
        towards the recomputed *new* without dropping below the least fixpoint.
        The default is domain-independent — take *new* only where it is below
        *old* — and a domain that can do better should override it (an interval
        domain by replacing an extremal bound while keeping a finite one).
        Declaring it here is what makes the capability part of the interface
        instead of something each engine caller has to reinvent.
        """
        return _default_narrow(self, old, new)


def _default_narrow(domain: Lattice[A], old: A, new: A) -> A:
    """The domain-independent narrowing: descend to *new*, or stay at *old*.

    Sound for any lattice — the result is between the least fixpoint and *old* —
    and enough to recover a bounded loop's range, since the recomputed state of a
    guarded loop head is genuinely below the widened one. (#3090)
    """
    return new if domain.leq(new, old) else old


def _narrowing(domain: Lattice[A]) -> Callable[[A, A], A]:
    """*domain*'s :meth:`Lattice.narrow`, or the generic one when it has none.

    A domain that subclasses :class:`Lattice` inherits the default; one that
    satisfies it only structurally (``IntervalDomain``) has no such attribute,
    and a missing narrowing must degrade to the generic rule rather than skip the
    descending phase for that domain entirely. (#3090)
    """
    narrow = getattr(domain, "narrow", None)
    if callable(narrow):
        return narrow
    return lambda old, new: _default_narrow(domain, old, new)


_NEGATED = {"<": ">=", "<=": ">", ">": "<=", ">=": "<", "==": "!=", "!=": "=="}


@dataclass(frozen=True, slots=True)
class Condition:
    """A branch guard: ``lhs op rhs`` holds on the edge it labels (#3087).

    Deliberately flat — a comparison of a variable against a constant
    (``require(price > 0)``) or against another variable
    (``require(amount <= balance)``), which is the shape Solidity guards
    overwhelmingly take. A conjunction is several conditions on the same edge,
    applied in sequence; anything richer a domain cannot interpret refines to
    nothing, which is imprecise but sound.
    """

    lhs: str
    op: str
    rhs: str | int

    def negate(self) -> Condition | None:
        """The guard that holds on the *other* edge of the branch.

        ``None`` when the operator is not one this type knows how to invert —
        the caller must then leave the else-edge unrefined rather than guess a
        complement, since a wrong refinement is unsound (it would drop reachable
        states, i.e. manufacture proofs).
        """
        flipped = _NEGATED.get(self.op)
        return None if flipped is None else Condition(self.lhs, flipped, self.rhs)


class Refinable(Lattice[A], Protocol[A]):
    """A :class:`Lattice` that can also *refine* a state by a branch condition.

    Kept separate from :class:`Lattice` rather than added to it (#3087): the
    engine works with any lattice, and a domain that cannot interpret conditions
    stays a perfectly good — just less precise — domain instead of becoming a
    non-conformer. The fixpoint discovers the capability at run time, so a domain
    only implements :meth:`assume` for the conditions it can actually use.
    """

    def assume(self, state: A, condition: Condition) -> A:
        """*state* narrowed by *condition* holding.

        Must return ``bottom()`` when the condition is unsatisfiable in the
        abstract, and *state* unchanged when the domain cannot interpret it —
        never a state that drops behaviours the condition permits.
        """


def _condition_refiner(domain: Lattice[A]) -> Callable[[A, Condition], A] | None:
    """*domain*'s :meth:`Refinable.assume`, or None if it does not have one.

    The name ``assume`` predates the protocol: ``ZoneDomain.assume(z, a, b, c)``
    is the zone-relational guard, and calling *that* with a :class:`Condition`
    would raise in the middle of a fixpoint. Probing the signature keeps such a
    domain merely unrefined — the sound fallback — instead of crashing the
    analysis. (#3087)
    """
    assume = getattr(domain, "assume", None)
    if not callable(assume):
        return None
    try:
        inspect.signature(assume).bind(None, None)
    except (TypeError, ValueError):
        return None
    return assume


@dataclass(frozen=True, slots=True)
class _Component:
    """One cyclic element of a weak topological order (#3091).

    *head* is the component's widening point; *body* is the weak topological
    order of the rest of its strongly connected subgraph, so a nested loop is
    itself a component and gets stabilised before the loop around it moves on.
    """

    head: str
    body: tuple[str | _Component, ...]


# A weak topological order: plain nodes (acyclic — visit once, in sequence) and
# components (cyclic — iterate until they settle).
_Wto = tuple[str | _Component, ...]


def _component_heads(wto: _Wto) -> set[str]:
    """The widening points of *wto* — every component head, at every depth."""
    heads: set[str] = set()
    for element in wto:
        if isinstance(element, _Component):
            heads.add(element.head)
            heads |= _component_heads(element.body)
    return heads


@dataclass(frozen=True, slots=True)
class CFG:
    """A control-flow graph: a start node, each node's successors, and the guards.

    *edge_conditions* labels an edge with the guard that must hold to take it —
    the true edge of ``if (x > 0)`` with ``x > 0``, the false edge with its
    negation. Unlabelled edges (the default) propagate unrefined, so an existing
    caller sees exactly the old behaviour. (#3087)
    """

    start: str
    successors: dict[str, tuple[str, ...]]
    edge_conditions: dict[tuple[str, str], Condition | tuple[Condition, ...]] = field(
        default_factory=dict
    )

    def conditions_on(self, src: str, dst: str) -> tuple[Condition, ...]:
        """The guard conjunction on ``src → dst`` — empty when it is unguarded.

        A single condition may be given unwrapped; an edge mapped explicitly to
        ``None`` reads as unguarded, since ``.get`` only defaults an *absent* key.
        """
        cond = self.edge_conditions.get((src, dst))
        if cond is None:
            return ()
        return (cond,) if isinstance(cond, Condition) else tuple(cond)

    def nodes(self) -> set[str]:
        ns = {self.start, *self.successors.keys()}
        for succs in self.successors.values():
            ns.update(succs)
        return ns

    def preds(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {n: [] for n in self.nodes()}
        for node, succs in self.successors.items():
            for s in succs:
                out.setdefault(s, []).append(node)
        return out

    def wto(self) -> _Wto:
        """Bourdoncle's weak topological order over the nodes reachable from
        :attr:`start` (#3091).

        A hierarchical ordering in which every edge runs forward except the back
        edges into a component's head — i.e. exactly the order chaotic iteration
        wants, since a node is then recomputed only once every predecessor
        outside its own loop has settled. It is the same back-edge DFS
        :meth:`loop_heads` used to run on its own, so the sequence *and* the
        loop heads now come out of one traversal instead of two.
        """
        dfn: dict[str, float] = dict.fromkeys(self.nodes(), 0)
        stack: list[str] = []
        num = 0

        def component(head: str) -> _Component:
            """Order the strongly connected subgraph entered at *head*, minus
            *head* itself — recursively, so inner loops become inner components."""
            body: list[str | _Component] = []
            for s in self.successors.get(head, ()):
                if dfn[s] == 0:
                    visit(s, body)
            return _Component(head, tuple(body))

        def visit(v: str, partition: list[str | _Component]) -> float:
            nonlocal num
            stack.append(v)
            num += 1
            dfn[v] = num
            head: float = num
            loop = False
            for s in self.successors.get(v, ()):
                low = visit(s, partition) if dfn[s] == 0 else dfn[s]
                if low <= head:
                    head, loop = low, True
            if head != dfn[v]:
                return head  # v belongs to a component headed further up
            dfn[v] = inf  # placed: never re-entered
            popped = stack.pop()
            if loop:
                while popped != v:
                    dfn[popped] = 0  # re-open the SCC for the nested ordering
                    popped = stack.pop()
                partition.insert(0, component(v))
            else:
                partition.insert(0, v)
            return head

        top: list[str | _Component] = []
        visit(self.start, top)
        return tuple(top)

    def loop_heads(self) -> set[str]:
        """The widening points: the head of every :meth:`wto` component.

        This used to be its own DFS collecting back-edge targets, whose
        structural findings were then thrown away; the weak topological order
        computes the same heads while ordering the graph, so this reads them off
        rather than traversing a second time (#3091).
        """
        return _component_heads(self.wto())


@dataclass(frozen=True, slots=True)
class FixpointResult(Generic[A]):
    """A fixpoint run: the out-states plus *how* the run ended.

    The dataclass used to be private and was never constructed, so the iteration
    count was tracked and thrown away and a run that merely exhausted
    ``max_iterations`` was indistinguishable from one that reached a
    post-fixpoint. ``converged`` is False in that case: the states are whatever
    the last iteration happened to hold and must not be read as a proof. (#3085)

    ``dead_edges`` are the branches whose guard is unsatisfiable in the abstract
    — free evidence once conditions refine edges (#3087). It is ``None``, not
    ``()``, whenever the question was not answered soundly (no refinement in
    play, or a run the backstop stopped): empty must mean *proven none*, never
    *not checked*.

    ``narrowing_iterations`` counts the states the descending phase actually
    tightened (#3090); zero means widening's over-approximation was kept as-is —
    either nothing could be recovered, or the phase never ran because the
    ascending one did not converge.
    """

    states: dict[str, A]
    iterations: int
    converged: bool
    dead_edges: tuple[tuple[str, str], ...] | None = None
    narrowing_iterations: int = 0


def _edge_refiner(
    cfg: CFG,
    domain: Lattice[A],
    edge_filter: Callable[[str, str, A], A] | None,
) -> Callable[[str, str, A], A] | None:
    """The filter applied to ``out[src]`` before it joins into *dst*, or None.

    An explicit *edge_filter* wins; otherwise one is built from the CFG's guards
    and the domain's :meth:`Refinable.assume`. Both missing means no refinement
    at all, which is the pre-#3087 behaviour: sound, just imprecise.
    """
    if edge_filter is not None:
        return edge_filter
    assume = _condition_refiner(domain)
    if assume is None or not cfg.edge_conditions:
        return None

    def refine(src: str, dst: str, state: A) -> A:
        for condition in cfg.conditions_on(src, dst):
            state = assume(state, condition)
        return state

    return refine


def _dead_edges(
    cfg: CFG,
    domain: Lattice[A],
    out: dict[str, A],
    refine: Callable[[str, str, A], A],
) -> tuple[tuple[str, str], ...]:
    """Edges whose guard refines a *reachable* predecessor's out-state to ⊥.

    Only sound to read off a converged fixpoint: mid-run an out-state is still
    ascending, so a ⊥ there says "not yet reached", not "unreachable". A source
    that is itself ⊥ is skipped — its successors are dead because the code
    leading to them is, which is not a claim about the guard. (#3087)
    """
    bottom = domain.bottom()
    dead: list[tuple[str, str]] = []
    for src in sorted(cfg.successors):
        if domain.leq(out[src], bottom):
            continue
        for dst in cfg.successors[src]:
            if domain.leq(refine(src, dst, out[src]), bottom):
                dead.append((src, dst))
    return tuple(dead)


def _wto_sequence(wto: _Wto) -> list[str]:
    """*wto* flattened to a node sequence — each component's head, then its body.

    The descending phase walks the same structural order the ascending one does,
    so narrowing cannot reintroduce the dependence on node *names* that #3091
    removed. (#3090)
    """
    order: list[str] = []
    for element in wto:
        if isinstance(element, _Component):
            order.append(element.head)
            order.extend(_wto_sequence(element.body))
        else:
            order.append(element)
    return order


def fixpoint_result(
    cfg: CFG,
    domain: Lattice[A],
    transfer: Callable[[str, A], A],
    entry_state: A,
    *,
    max_iterations: int = 10_000,
    edge_filter: Callable[[str, str, A], A] | None = None,
    widening_delay: int = 3,
    narrowing_passes: int = 3,
) -> FixpointResult[A]:
    """Compute the least (widened) fixpoint over *cfg* in *domain*.

    ``transfer(node, in_state)`` is the node's abstract semantics. Each node's
    in-state is the join of its predecessors' out-states, **each refined by the
    guard on the edge it arrives along** (#3087); widening is applied at loop
    heads so an infinite-height domain terminates. The ``max_iterations`` guard
    is a safety backstop, not the termination argument (widening is) — see
    :attr:`FixpointResult.converged` for whether it was the backstop that stopped
    the run.

    The transfer stays node-indexed and the per-edge refinement is a separate
    ``edge_filter(src, dst, state)``, so the two concerns compose: pass one
    explicitly, or label :attr:`CFG.edge_conditions` and let a
    :class:`Refinable` domain's ``assume`` do it. Refinement only ever shrinks a
    predecessor's contribution, and in-states still accumulate with ``join``, so
    the iteration remains ascending and widening still terminates it.

    Nodes are visited in :meth:`CFG.wto` order, each component stabilised before
    the iteration moves outward, rather than by a FIFO worklist seeded with
    ``sorted(cfg.nodes())`` (#3091). Alphabetical order could widen a join point
    before all of its predecessors had finished ascending, and with no narrowing
    to recover it that precision was gone for good; worse, it made the analysis
    depend on what the basic blocks were *named*, so renaming a block could
    change the result. Nodes unreachable from ``start`` are not iterated: they
    keep their ⊥ initialisation, which is what unreachable means.

    Two precision measures bracket the widening (#3090). A loop head *joins* for
    its first ``widening_delay`` visits and only widens after that, so a bounded
    Solidity loop (``for (uint i = 0; i < 10; i++)``) usually reaches its exact
    fixpoint with no widening at all; and once the ascending iteration converges,
    ``narrowing_passes`` descending passes re-tighten the widened states through
    :meth:`Lattice.narrow`. Both are precision-only — the result stays a sound
    post-fixpoint — but without them a counter that provably stays in
    ``[0, 100]`` was returned as ``[0, 2^256 - 1]``, which is an ``unknown`` an
    auditor still has to work through by hand. Set either to ``0`` for the old
    eager-widening behaviour.
    """
    preds = cfg.preds()
    refine = _edge_refiner(cfg, domain, edge_filter)
    narrow = _narrowing(domain)
    wto = cfg.wto()
    heads = _component_heads(wto)
    inn: dict[str, A] = {n: domain.bottom() for n in cfg.nodes()}
    inn[cfg.start] = entry_state
    out: dict[str, A] = {n: transfer(n, inn[n]) for n in cfg.nodes()}

    iterations = 0
    narrowed = 0
    capped = False
    visits: dict[str, int] = dict.fromkeys(cfg.nodes(), 0)

    def step(node: str) -> bool:
        """Recompute *node*; True if its out-state moved (successors are stale)."""
        nonlocal iterations, capped
        if iterations >= max_iterations:
            capped = True  # the backstop stopped the run — this is no post-fixpoint
            return False
        iterations += 1
        # in[node] = entry (for start) joined with all predecessors' out, each
        # narrowed by the guard on that edge — the `require(x > 0)` refinement
        # the engine used to have no way to express, so every guarded variable
        # was analysed at full range on both arms of the branch (#3087).
        joined = entry_state if node == cfg.start else domain.bottom()
        for p in preds.get(node, []):
            arriving = out[p] if refine is None else refine(p, node, out[p])
            joined = domain.join(joined, arriving)
        new_in = joined
        if node in heads:
            visits[node] += 1
            # Widening delay: a head joins for its first `widening_delay` visits
            # and widens only after that. Widening on the first revisit threw the
            # bound away for the rest of the run — a loop that runs ten times was
            # extrapolated to the full type range on iteration two. Termination
            # is untouched: the delay is finite, so widening still governs the
            # tail of the sequence. (#3090)
            if visits[node] > widening_delay:
                new_in = domain.widen(inn[node], joined)
        # Re-process only when the new in-state genuinely *adds* information —
        # the standard chaotic-iteration condition. The guard used to also fire
        # on `inn[node] != new_in`, a purely structural difference, which made
        # the `leq` test dead: a domain with two representations of the same
        # abstract value (every empty `Interval` is ⊥) was then re-processed on
        # a *descending* step, so the iteration was no longer ascending and only
        # `max_iterations` stopped the oscillation. Accumulating with `join`
        # keeps the in-state ascending even when `new_in` is merely incomparable,
        # which is what widening's termination argument rests on. (#3085)
        if domain.leq(new_in, inn[node]):
            return False
        inn[node] = domain.join(inn[node], new_in)
        new_out = transfer(node, inn[node])
        if new_out == out[node]:
            return False
        out[node] = new_out
        return True

    def run(elements: tuple[str | _Component, ...]) -> bool:
        """One pass over a WTO sequence; True if anything moved."""
        moved = False
        for element in elements:
            if capped:
                break
            if isinstance(element, _Component):
                moved |= stabilise(element)
            else:
                moved |= step(element)
        return moved

    def stabilise(comp: _Component) -> bool:
        """Iterate a component — widening at its head — until it settles.

        Every cycle inside a component runs through its head (inner cycles are
        inner components, stabilised by this same recursion), so once a pass
        moves nothing the component is at its fixpoint and the iteration can
        leave it for good instead of re-queueing it behind unrelated nodes.
        """
        moved = False
        while not capped:
            changed = step(comp.head)
            changed |= run(comp.body)
            if not changed:
                break
            moved = True
        return moved

    def descend(node: str) -> bool:
        """One descending step at *node*; True if its out-state moved.

        The in-state is recomputed exactly as :func:`step` does and then narrowed
        against the widened one, but the result is taken only on a *strict*
        descent. That keeps the chain decreasing, which is both the phase's own
        termination argument — whatever ``narrow`` a domain supplies — and what
        keeps every state above the least fixpoint, i.e. still sound. (#3090)
        """
        nonlocal narrowed
        joined = entry_state if node == cfg.start else domain.bottom()
        for p in preds.get(node, []):
            arriving = out[p] if refine is None else refine(p, node, out[p])
            joined = domain.join(joined, arriving)
        candidate = narrow(inn[node], joined) if node in heads else joined
        if not domain.leq(candidate, inn[node]) or domain.leq(inn[node], candidate):
            return False
        narrowed += 1
        inn[node] = candidate
        new_out = transfer(node, candidate)
        if new_out == out[node]:
            return False
        out[node] = new_out
        return True

    run(wto)
    # Descending (narrowing) iteration — recover what widening extrapolated away.
    # Only from a real post-fixpoint: a run the backstop stopped holds no such
    # guarantee, and descending from states that are not already above the least
    # fixpoint could tighten them past what is sound (#3090).
    if not capped:
        order = _wto_sequence(wto)
        for _ in range(narrowing_passes):
            moved = False
            for node in order:
                moved |= descend(node)
            if not moved:
                break
    # A guard that refines a reachable state to ⊥ marks an impossible branch —
    # withheld unless the run reached a real post-fixpoint *and* something was
    # actually refining edges, since "no dead edges found" and "nobody looked"
    # must not read the same (#3087).
    dead = _dead_edges(cfg, domain, out, refine) if refine and not capped else None
    return FixpointResult(
        states=out,
        iterations=iterations,
        converged=not capped,
        dead_edges=dead,
        narrowing_iterations=narrowed,
    )


def fixpoint(
    cfg: CFG,
    domain: Lattice[A],
    transfer: Callable[[str, A], A],
    entry_state: A,
    *,
    max_iterations: int = 10_000,
    edge_filter: Callable[[str, str, A], A] | None = None,
    widening_delay: int = 3,
    narrowing_passes: int = 3,
) -> dict[str, A]:
    """The out-states of :func:`fixpoint_result`, for callers that need only them.

    Use :func:`fixpoint_result` when it matters whether the run actually reached
    a post-fixpoint — this shape cannot tell a converged run from a capped one,
    nor report the dead branches edge refinement found (#3087) or how much the
    descending phase recovered (#3090).
    """
    return fixpoint_result(
        cfg,
        domain,
        transfer,
        entry_state,
        max_iterations=max_iterations,
        edge_filter=edge_filter,
        widening_delay=widening_delay,
        narrowing_passes=narrowing_passes,
    ).states


# ── The contract as a transition system (#3096) ──────────────────────────────


def _cells_of(*envs: Mapping[str, A]) -> tuple[str, ...]:
    """The union of *envs*' cell names, in first-seen order.

    Set union would make the analysis depend on hash order, the same way
    ``sorted(cfg.nodes())`` made it depend on node names (#3091).
    """
    names: dict[str, None] = {}
    for env in envs:
        names.update(dict.fromkeys(env))
    return tuple(names)


class EnvironmentLattice(Generic[A]):
    """A base domain lifted pointwise to a map of named cells (#3096).

    Abstract storage is one abstract value per storage variable, so this is all
    it takes to turn any domain the engine already has (intervals, signs) into a
    domain over a *contract's* state. It is a lattice in its own right — the
    intra-procedural :func:`fixpoint` runs over it unchanged, which is how a
    function body's abstract semantics is computed in the same currency the
    contract fixpoint speaks.

    A cell absent from the map — or mapped explicitly to ``None`` — reads as ⊥
    for that cell ("no value reaches here"), which is what makes ⊥ the empty
    environment and the lift a lattice. It also hands the transition layer its
    frame rule for free: joining a *partial* post-image onto the pre-state
    leaves every cell the transition did not mention exactly as it was. The one
    dangerous case — a summary that writes a cell it omits — is caught by
    :func:`contract_fixpoint` from the declared write set, rather than read as
    "unchanged".
    """

    def __init__(self, base: Lattice[A]) -> None:
        self.base = base
        self._narrow = _narrowing(base)
        self._refine = _condition_refiner(base)

    def bottom(self) -> dict[str, A]:
        return {}

    def cell(self, env: Mapping[str, A], name: str) -> A:
        """*env*'s abstract value for *name* — absent **or null** reads as ⊥.

        ``.get(name, bottom)`` would only default an *absent* key, and an
        environment reconstructed from an artifact carries explicit nulls.
        """
        value = env.get(name)
        return self.base.bottom() if value is None else value

    def join(self, x: Mapping[str, A], y: Mapping[str, A]) -> dict[str, A]:
        return {n: self.base.join(self.cell(x, n), self.cell(y, n))
                for n in _cells_of(x, y)}

    def leq(self, x: Mapping[str, A], y: Mapping[str, A]) -> bool:
        return all(self.base.leq(self.cell(x, n), self.cell(y, n))
                   for n in _cells_of(x, y))

    def widen(self, old: Mapping[str, A], new: Mapping[str, A]) -> dict[str, A]:
        return {n: self.base.widen(self.cell(old, n), self.cell(new, n))
                for n in _cells_of(old, new)}

    def narrow(self, old: Mapping[str, A], new: Mapping[str, A]) -> dict[str, A]:
        return {n: self._narrow(self.cell(old, n), self.cell(new, n))
                for n in _cells_of(old, new)}

    def unknown(self) -> A | None:
        """The base domain's ⊤, or ``None`` when it does not publish one.

        :class:`Lattice` requires ``bottom`` and not ``top``, so a layer that has
        to say "this cell could now be anything" cannot always say it. ``None``
        makes that explicit: substituting ⊥ would read as *unreachable* — a
        vacuous proof of every property over the cell — which is exactly the
        false green this module exists to avoid.
        """
        top = getattr(self.base, "top", None)
        return top() if callable(top) else None

    def assume(self, env: Mapping[str, A], condition: Condition) -> dict[str, A]:
        """*env* refined by *condition*, when the base domain can refine (#3087).

        Only a ``cell op literal`` guard is lifted. ``amount <= balance`` is a
        *relation* between two cells, and a domain lifted pointwise holds no
        relations — refining either cell by it would need information the lift
        cannot represent, so it is left unrefined: imprecise, never unsound.
        """
        if self._refine is None or not isinstance(condition.rhs, int):
            return dict(env)
        if condition.lhs not in env:
            return dict(env)
        refined = dict(env)
        refined[condition.lhs] = self._refine(self.cell(env, condition.lhs), condition)
        return refined


#: How mid-transition reentry was handled. Recorded on the result because every
#: fact it carries is relative to the choice (#3096): an external call is a point
#: where control leaves and another entry point may run before this one finishes.
#: ``REENTRANT`` is the sound treatment — at such a point the full transition
#: relation may apply, so every cell any transition writes becomes ⊤.
#: ``NON_REENTRANT`` restricts the claim to the effect-typed non-reentrant
#: fragment ``effect_scan`` identifies, and must be established, not assumed.
REENTRANT = "reentrant"
NON_REENTRANT = "non-reentrant-fragment"


@dataclass(frozen=True, slots=True)
class StorageTransition(Generic[A]):
    """One ``external`` / ``public`` entry point, as a transition over storage.

    ``post(pre)`` is the entry point's abstract semantics: the storage
    environment after it runs from *pre*. It may be *partial* — cells it does not
    mention are unchanged (see :class:`EnvironmentLattice`) — and it returns
    ``None`` when the post-image could not be computed at all, which
    :func:`contract_fixpoint` degrades to ⊤ rather than to "nothing happened".
    It must be **monotone** (a wider pre-state may not yield a narrower
    post-state), the standing requirement on any abstract transformer: the
    ascending iteration's termination and the descending phase's soundness both
    rest on it. :func:`transition_from_cfg` builds one that is.

    ``writes`` is the declared storage write set. ``()`` means *established* to
    write nothing; ``None`` means *unknown*, and an unknown write set makes every
    tracked cell a possible write wherever the distinction matters. Declaring it
    is what lets the layer catch a summary that silently drops a cell it writes.

    ``external_call`` marks a body that hands control out mid-transition — the
    reentry points of the system.
    """

    name: str
    post: Callable[[dict[str, A]], Mapping[str, A] | None]
    writes: tuple[str, ...] | None = None
    external_call: bool = False


@dataclass(frozen=True, slots=True)
class ContractSystem(Generic[A]):
    """A contract as a transition system: its entry points over storage (#3096).

    Every transition is joined regardless of who may call it. That is sound —
    an adversary who cannot call a permissioned entry point only sees fewer
    states than the analysis considers — and imprecise: a fact that holds only
    because a transition is ``onlyOwner`` is lost. Parameterising reachability by
    caller role (the p1 access model) is the refinement that recovers it.
    """

    transitions: tuple[StorageTransition[A], ...]
    reentrancy: str = REENTRANT


@dataclass(frozen=True, slots=True)
class ContractFixpointResult(Generic[A]):
    """A contract fixpoint: the reachable-storage over-approximation, and how.

    ``state`` is the abstract storage the iteration settled on. On a converged
    run it *is* the strongest invariant the domain can express — every reachable
    storage state is inside it. On a run the round cap stopped, or one that
    needed a ⊤ the domain does not publish, it is whatever the last round
    happened to hold: :attr:`converged` is then False and :attr:`invariant`
    withholds it, because a state that is not a post-fixpoint proves nothing.

    ``reentrancy`` and ``reentry_points`` record *which assumption was made* —
    a bound that survives only under :data:`NON_REENTRANT` is a different claim
    from one that survives arbitrary interleaving, and the two must not read the
    same. ``degraded`` lists the transitions whose post-image could not be
    computed and were over-approximated instead.
    """

    state: dict[str, A]
    rounds: int
    converged: bool
    reentrancy: str = REENTRANT
    reentry_points: tuple[str, ...] = ()
    degraded: tuple[str, ...] = ()
    narrowing_rounds: int = 0

    @property
    def invariant(self) -> dict[str, A] | None:
        """The proven storage invariant, or ``None`` when none was established."""
        return dict(self.state) if self.converged else None

    @property
    def notes(self) -> str:
        """One line an artifact can carry: what was proven, under what."""
        if not self.converged:
            note = (f"no contract invariant established after {self.rounds} round(s). "
                    "The state below is not a post-fixpoint and proves nothing")
        else:
            note = (f"contract fixpoint over {len(self.state)} storage cell(s) reached "
                    f"in {self.rounds} round(s)")
        if self.reentrancy == NON_REENTRANT and self.reentry_points:
            note += ("; assumes the non-reentrant fragment, which does not hold under "
                     "mid-transition reentry, and "
                     f"{', '.join(self.reentry_points)} make external calls")
        elif self.reentry_points:
            note += (f"; {len(self.reentry_points)} reentry point(s) treated as "
                     "points where any transition may run: "
                     f"{', '.join(self.reentry_points)}")
        note += "; joined over every entry point regardless of caller permission"
        if self.degraded:
            note += f"; degraded to ⊤ for {', '.join(self.degraded)}"
        return note


def _tracked_cells(
    system: ContractSystem[A], initial: Mapping[str, A]
) -> tuple[str, ...]:
    """Every storage cell the system can touch: the initial state plus writes."""
    cells: dict[str, None] = dict.fromkeys(initial)
    for t in system.transitions:
        cells.update(dict.fromkeys(t.writes or ()))
    return tuple(cells)


def _reentry_writes(
    system: ContractSystem[A], cells: tuple[str, ...]
) -> tuple[str, ...]:
    """What a mid-transition reentry may move: every cell any transition writes.

    One undeclared write set means the answer is not known, and the sound answer
    is then *every* tracked cell — narrowing it to the declared ones would be a
    guess about the transition nobody described.
    """
    if any(t.writes is None for t in system.transitions):
        return cells
    written: dict[str, None] = {}
    for t in system.transitions:
        written.update(dict.fromkeys(t.writes or ()))
    return tuple(written)


def contract_fixpoint(
    system: ContractSystem[A],
    domain: EnvironmentLattice[A],
    initial: Mapping[str, A],
    *,
    max_rounds: int = 100,
    widening_delay: int = 3,
    narrowing_passes: int = 3,
) -> ContractFixpointResult[A]:
    """The fixpoint over *system*'s storage, from the constructor's post-state.

    ``F(S) = initial ⊔ ⨆ post_t(S)`` iterated until stable: start from what
    deployment leaves behind, repeatedly join the post-image of every entry
    point, widen once the ascent has had ``widening_delay`` rounds to be exact,
    then descend through ``narrowing_passes`` narrowing rounds. The least such
    ``S`` over-approximates every storage state any sequence of calls can reach,
    so a property that holds throughout it is an invariant of the contract — that
    is the framing an intra-procedural CFG fixpoint cannot produce no matter how
    good its domain is (#3096).

    Degradation is explicit at every point where the abstraction runs out. A
    ``post`` that raises or returns ``None`` over-approximates to ⊤ over every
    cell it could write; a ``post`` that omits a cell its ``writes`` declares is
    havocked on that cell rather than read as leaving it alone; and if the base
    domain publishes no ⊤ at all, the run cannot over-approximate and reports
    ``converged=False`` instead of a fact it did not establish.
    """
    cells = _tracked_cells(system, initial)
    reentry_cells = _reentry_writes(system, cells)
    # Named in both modes: under REENTRANT these are the points havocked, under
    # NON_REENTRANT they are exactly what the assumption is carrying.
    reentry_points = tuple(t.name for t in system.transitions if t.external_call)
    unknown = domain.unknown()
    degraded: dict[str, None] = {}
    withheld = False

    def havoc(env: Mapping[str, A], names: Iterable[str]) -> dict[str, A]:
        """*env* with every cell in *names* set to ⊤ — or nothing, and withheld."""
        nonlocal withheld
        out = dict(env)
        if unknown is None:
            withheld = True
            return out
        for name in names:
            out[name] = unknown
        return out

    def post_image(t: StorageTransition[A], state: dict[str, A]) -> dict[str, A]:
        """*t*'s abstract post-image over *state*, over-approximated where needed."""
        try:
            raw = t.post(dict(state))
        except Exception:
            raw = None
        if raw is None:
            # The summary could not be computed. Its write set is then whatever
            # it was declared to be — and unknown means every tracked cell.
            degraded[f"{t.name} (post-image unavailable)"] = None
            return havoc(state, t.writes if t.writes is not None else cells)
        # A cell mapped to an explicit null carries no post-value — it is
        # *missing*, not ⊥. Keeping it would make the cell read as unreachable
        # (every property over it vacuously true) and would slip past the
        # declared-write check below, which only sees an absent key.
        post = {k: v for k, v in raw.items() if v is not None}
        missing = tuple(w for w in (t.writes or ()) if w not in post)
        if missing:
            # A cell the transition declares it writes but did not report is
            # *unknown*, never unchanged: the frame rule may only carry cells the
            # summary is known not to touch, or a summary that quietly dropped a
            # write would read as a conservation proof.
            degraded[f"{t.name} (no post-value for {', '.join(missing)})"] = None
            post = havoc(post, missing)
        if t.external_call and system.reentrancy == REENTRANT:
            # Control leaves mid-transition, so any entry point may have run in
            # between: everything any transition writes is unknown on exit.
            post = havoc(post, reentry_cells)
        return post

    def image(state: dict[str, A]) -> dict[str, A]:
        out = dict(initial)
        for t in system.transitions:
            out = domain.join(out, post_image(t, state))
        return out

    state = dict(initial)
    rounds = 0
    converged = False
    for _ in range(max_rounds):
        rounds += 1
        nxt = domain.join(state, image(state))
        if domain.leq(nxt, state):
            converged = True
            break
        # Widening delay: join for the first rounds so a system that settles on
        # its own settles exactly, and widen after that so one that does not
        # still terminates.
        state = domain.widen(state, nxt) if rounds > widening_delay else nxt

    narrowing_rounds = 0
    if converged:
        for _ in range(narrowing_passes):
            candidate = domain.narrow(state, image(state))
            # Strictly descending only — that keeps the chain decreasing (the
            # phase's own termination argument) and every state above the least
            # fixpoint, i.e. still sound. (#3090)
            if not domain.leq(candidate, state) or domain.leq(state, candidate):
                break
            state = candidate
            narrowing_rounds += 1

    if withheld:
        degraded["base domain publishes no ⊤, so a write could not be havocked"] = None
    return ContractFixpointResult(
        state=state,
        rounds=rounds,
        converged=converged and not withheld,
        reentrancy=system.reentrancy,
        reentry_points=reentry_points,
        degraded=tuple(degraded),
        narrowing_rounds=narrowing_rounds,
    )


def _exit_nodes(cfg: CFG) -> tuple[str, ...]:
    """The CFG's return points: reachable nodes with no successor."""
    return tuple(sorted(n for n in cfg.nodes() if not cfg.successors.get(n)))


def transition_from_cfg(
    name: str,
    cfg: CFG,
    domain: EnvironmentLattice[A],
    transfer: Callable[[str, dict[str, A]], dict[str, A]],
    *,
    writes: tuple[str, ...] | None = None,
    external_call: bool = False,
    exits: Iterable[str] | None = None,
    max_iterations: int = 10_000,
) -> StorageTransition[A]:
    """One function body as a :class:`StorageTransition` (#3096).

    The intra-procedural :func:`fixpoint_result` is the inner loop: run the body
    over the environment domain with the pre-storage as entry state, join the
    out-states of its return points and project that onto storage — the locals
    the body introduced are not part of the contract's state and do not survive
    the call.

    A body whose run the iteration cap stopped, or one with no return point at
    all, yields no post-image (``None``). The transition layer then
    over-approximates it, which is the point of the ``None``: the states of a
    capped run are not a post-fixpoint and must never be projected out as a
    summary.
    """

    def post(pre: dict[str, A]) -> dict[str, A] | None:
        result = fixpoint_result(
            cfg, domain, transfer, dict(pre), max_iterations=max_iterations)
        if not result.converged:
            return None
        returns = tuple(exits) if exits is not None else _exit_nodes(cfg)
        if not returns:
            return None
        out: dict[str, A] = domain.bottom()
        for node in returns:
            out = domain.join(out, result.states.get(node) or {})
        storage = set(pre) | set(writes or ())
        return {k: v for k, v in out.items() if k in storage}

    return StorageTransition(
        name=name, post=post, writes=writes, external_call=external_call)
