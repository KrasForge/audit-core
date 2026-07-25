"""Abstract-interpretation engine core — CFG fixpoint + widening (#2100)."""

from __future__ import annotations

from audit_core.logic.absint.engine import (
    CFG,
    Lattice,
    _Component,
    fixpoint,
    fixpoint_result,
)
from audit_core.logic.absint.interval import Interval, IntervalDomain
from audit_core.logic.absint.sign import BOTTOM, TOP, SignDomain


class TestCFG:
    def test_nodes_and_preds(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        assert cfg.nodes() == {"a", "b", "c"}
        assert cfg.preds()["b"] == ["a"]

    def test_loop_head_detected(self):
        # a -> b -> c -> b  (back edge to b)
        cfg = CFG("a", {"a": ("b",), "b": ("c",), "c": ("b",)})
        assert "b" in cfg.loop_heads()

    def test_no_loop(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        assert cfg.loop_heads() == set()


class TestFixpoint:
    def test_straight_line_propagates_state(self):
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        dom = SignDomain()
        # Identity transfer: each node passes its in-state through.
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        assert out["a"] == "pos"
        assert out["c"] == "pos"

    def test_join_at_merge_point(self):
        # a -> c, b -> c ; but only 'a' is the start, so 'b' is unreachable (bottom).
        cfg = CFG("a", {"a": ("c",), "b": ("c",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        # c joins a's pos with b's bottom → pos.
        assert out["c"] == "pos"

    def test_conflicting_paths_join_to_top(self):
        cfg = CFG("start", {"start": ("a", "b"), "a": ("merge",), "b": ("merge",)})
        dom = SignDomain()

        def transfer(node: str, s: str) -> str:
            if node == "a":
                return "pos"
            if node == "b":
                return "neg"
            return s

        out = fixpoint(cfg, dom, transfer, entry_state="zero")
        assert out["merge"] == TOP  # pos ⊔ neg = top

    def test_loop_terminates_with_widening(self):
        # A loop: head -> body -> head. Widening guarantees termination.
        cfg = CFG("head", {"head": ("body",), "body": ("head",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        # Reaches a fixpoint without hitting the iteration cap.
        assert out["head"] in {"pos", TOP}

    def test_unreachable_node_is_bottom(self):
        cfg = CFG("a", {"a": ("b",), "isolated": ("b",)})
        dom = SignDomain()
        out = fixpoint(cfg, dom, lambda n, s: s, entry_state="pos")
        assert out["isolated"] == BOTTOM


class _TwoRepDomain(Lattice[str]):
    """A lattice whose ⊤ has two structurally distinct representations.

    ``ta`` and ``tb`` are the *same* abstract value — ``leq`` holds both ways —
    exactly as every empty ``Interval`` is ⊥ for ``IntervalDomain.leq`` while
    ``Interval(5, 0) != Interval(1, 0)``. Used to pin #3085.
    """

    def bottom(self) -> str:
        return "bot"

    def join(self, x: str, y: str) -> str:
        if x == "bot":
            return y
        if y == "bot":
            return x
        return y  # ⊤ ⊔ ⊤ = ⊤; the later representation wins, as join() does

    def leq(self, x: str, y: str) -> bool:
        if x == "bot":
            return True
        return y != "bot"

    def widen(self, old: str, new: str) -> str:
        return self.join(old, new)


def _flip_at_body(node: str, state: str) -> str:
    """Identity, except the loop body swaps ⊤'s representation."""
    if node != "body" or state == "bot":
        return state
    return "tb" if state == "ta" else "ta"


class TestFixpointMonotonicity:
    def test_equivalent_representation_does_not_reprocess(self):
        # A node whose recomputed in-state is a differently-represented ⊥ adds no
        # information, yet the old guard's `inn[node] != new_in` disjunct made the
        # `leq` test dead and re-processed it anyway — a descending step inside an
        # iteration whose termination argument is that in-states only ascend.
        # Here 'b' must be transferred once (the seeding pass) and never again. (#3085)
        dom = IntervalDomain(8)
        cfg = CFG("a", {"a": ("b",)})
        transferred: list[str] = []

        def transfer(node: str, state: Interval) -> Interval:
            transferred.append(node)
            # An empty interval that is not bottom()'s representation — what
            # sub() yields on an empty operand.
            return Interval(0, -5) if node == "a" else state

        result = fixpoint_result(cfg, dom, transfer, entry_state=Interval(0, 0))
        assert transferred.count("b") == 1
        assert result.converged

    def test_reprocessing_on_a_descent_no_longer_oscillates(self):
        # With a widening loop head, re-processing on a purely structural change
        # let the in-state ping-pong between two representations of ⊤ forever, so
        # the run ended by exhausting max_iterations (10,000) and silently
        # returned whatever the last iteration held. It must now converge. (#3085)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})
        dom = _TwoRepDomain()
        result = fixpoint_result(cfg, dom, _flip_at_body, entry_state="ta", max_iterations=500)
        assert result.converged
        assert result.iterations < 20
        assert result.states["head"] in {"ta", "tb"}

    def test_iterations_do_not_scale_with_the_cap(self):
        # A run that converges by reaching a post-fixpoint costs the same whatever
        # the safety backstop is set to; one that terminates *by* the backstop
        # costs exactly the cap. Raising max_iterations 40x must change nothing. (#3085)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})
        dom = _TwoRepDomain()
        small = fixpoint_result(cfg, dom, _flip_at_body, entry_state="ta", max_iterations=500)
        large = fixpoint_result(cfg, dom, _flip_at_body, entry_state="ta", max_iterations=20_000)
        assert small.iterations == large.iterations
        assert small.states == large.states

    def test_capped_run_is_not_reported_as_converged(self):
        # The iteration count used to be tracked and discarded (_Result was never
        # constructed), so a run stopped by max_iterations was indistinguishable
        # from a real post-fixpoint — "empty ≠ clean" applies to fixpoints too. (#3085)
        class _UnboundedDomain(Lattice[int]):
            """Infinite height with a widening that does not extrapolate."""

            def bottom(self) -> int:
                return 0

            def join(self, x: int, y: int) -> int:
                return max(x, y)

            def leq(self, x: int, y: int) -> bool:
                return x <= y

            def widen(self, old: int, new: int) -> int:
                return self.join(old, new)

        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})
        result = fixpoint_result(
            cfg,
            _UnboundedDomain(),
            lambda n, s: s + 1 if n == "body" else s,
            entry_state=1,
            max_iterations=50,
        )
        assert not result.converged
        assert result.iterations == 50

    def test_fixpoint_returns_the_result_states(self):
        # fixpoint() is the states-only shape of fixpoint_result(); the two must
        # not drift apart now that the engine has both entry points. (#3085)
        cfg = CFG("a", {"a": ("b",), "b": ("c",)})
        dom = SignDomain()
        result = fixpoint_result(cfg, dom, lambda n, s: s, entry_state="pos")
        assert fixpoint(cfg, dom, lambda n, s: s, entry_state="pos") == result.states


_BOT = -1  # ⊥ — below every bound
_TOP = 1 << 30  # ⊤ — the widened, useless bound


class _BoundDomain(Lattice[int]):
    """A lattice of upper bounds: ⊥ < 0 < 1 < … < ⊤.

    ``widen`` extrapolates straight to ⊤ the moment a bound grows — the classic
    infinite-height behaviour, and what makes *when* a widening point is visited
    observable in the result: widen too early and, with no narrowing to recover
    it (K6), the precision is gone for the rest of the run.
    """

    def bottom(self) -> int:
        return _BOT

    def join(self, x: int, y: int) -> int:
        return max(x, y)

    def leq(self, x: int, y: int) -> bool:
        return x <= y

    def widen(self, old: int, new: int) -> int:
        if old == _BOT or new <= old:
            return self.join(old, new)
        return _TOP


def _two_arm_loop(entry: str, left: str, right: str, head: str):
    """entry → {left, right} → head → head: a widening point whose in-state only
    settles once *both* arms have been transferred. Returns the CFG, a transfer
    keyed by role rather than by name, and the name→role map."""
    cfg = CFG(
        entry,
        {entry: (left, right), left: (head,), right: (head,), head: (head,)},
    )
    roles = {entry: "entry", left: "left", right: "right", head: "head"}

    def transfer(node: str, state: int) -> int:
        role = roles[node]
        if state == _BOT:
            return _BOT  # strict: unreachable stays unreachable
        if role == "left":
            return 1
        if role == "right":
            return 2
        return state

    return cfg, transfer, roles


def _by_role(states: dict[str, int], roles: dict[str, str]) -> dict[str, int]:
    return {roles[node]: value for node, value in states.items()}


class TestIterationOrder:
    def test_result_is_invariant_under_node_renaming(self):
        # The worklist was seeded with `sorted(cfg.nodes())`, so visit order came
        # from the node *names*: naming the loop head 'b_head' widened it after
        # only one arm of the branch had been transferred (→ ⊤), while naming it
        # 'z_head' let both arms land first (→ 2). Renaming a basic block must
        # not change what the analysis proves. (#3091)
        cfg_a, transfer_a, roles_a = _two_arm_loop("s", "a1", "c2", "b_head")
        cfg_z, transfer_z, roles_z = _two_arm_loop("s", "m1", "m2", "z_head")
        dom = _BoundDomain()
        first = _by_role(fixpoint(cfg_a, dom, transfer_a, entry_state=0), roles_a)
        second = _by_role(fixpoint(cfg_z, dom, transfer_z, entry_state=0), roles_z)
        assert first == second

    def test_widening_waits_for_every_predecessor_outside_the_loop(self):
        # Widening a join point whose predecessors had not finished ascending
        # threw away precision permanently: the head widened 1 → 2 and jumped to
        # ⊤ although 2 is a perfectly good post-fixpoint. In weak topological
        # order both arms precede the head, so the first widening already sees
        # the full join. (#3091)
        cfg, transfer, roles = _two_arm_loop("s", "a1", "c2", "b_head")
        states = _by_role(fixpoint(cfg, _BoundDomain(), transfer, entry_state=0), roles)
        assert states["head"] == 2

    def test_wto_orders_a_loop_head_after_the_nodes_entering_it(self):
        # The order is structural, not alphabetical: 'a1' and 'c2' both feed the
        # head, so both must precede it in the order the fixpoint walks. (#3091)
        cfg, _, _ = _two_arm_loop("s", "a1", "c2", "b_head")
        order = [e.head if isinstance(e, _Component) else e for e in cfg.wto()]
        assert order.index("a1") < order.index("b_head")
        assert order.index("c2") < order.index("b_head")

    def test_nested_loop_is_a_nested_component(self):
        # An inner loop must be stabilised before the outer one iterates again,
        # which is what nesting the components expresses; the flat back-edge DFS
        # knew both heads but discarded that they were nested. (#3091)
        cfg = CFG(
            "entry",
            {
                "entry": ("outer",),
                "outer": ("inner",),
                "inner": ("inner", "outer"),
            },
        )
        (entry, outer) = cfg.wto()
        assert entry == "entry"
        assert isinstance(outer, _Component) and outer.head == "outer"
        assert [e.head for e in outer.body if isinstance(e, _Component)] == ["inner"]
        assert cfg.loop_heads() == {"outer", "inner"}

    def test_a_node_reached_from_dead_code_too_is_still_iterated(self):
        # The order walks only what is reachable from `start`, so a node that a
        # dead node also points into must not be dropped along with it: 'b' is
        # reachable from 'a' and has to reach its fixpoint, while 'dead' keeps
        # its ⊥ in-state and contributes nothing to the join. (#3091)
        cfg = CFG("a", {"a": ("b",), "dead": ("b",), "b": ("b",)})

        def transfer(node: str, state: int) -> int:
            if state == _BOT:
                return _BOT  # strict: unreachable stays unreachable
            return state

        states = fixpoint(cfg, _BoundDomain(), transfer, entry_state=3)
        assert states["dead"] == _BOT
        assert states["b"] == 3


class _NoDescentDomain(_BoundDomain):
    """A ``_BoundDomain`` whose own narrowing declines to descend.

    Used to observe *which* narrowing the engine applies: this one keeps the
    widened value, so a head it governs must stay at ⊤ where the inherited
    default recovers the real bound.
    """

    def narrow(self, old: int, new: int) -> int:
        return old


def _counting_loop(limit: int):
    """entry → head → body → head, where the body is ``if (i < limit) i++``.

    The counter provably stays in ``[0, limit]`` — the bounded-loop shape
    Solidity is made of, and exactly what widening extrapolates away.
    """
    cfg = CFG("entry", {"entry": ("head",), "head": ("body",), "body": ("head",)})

    def transfer(node: str, state: Interval) -> Interval:
        if node != "body" or state.is_empty:
            return state
        guarded = Interval(state.lo, min(state.hi, limit - 1))
        if guarded.is_empty:
            return Interval(1, 0)
        return Interval(guarded.lo + 1, guarded.hi + 1)

    return cfg, transfer


class TestNarrowing:
    def test_descending_phase_recovers_a_bounded_counter(self):
        # Widening sent a counter that provably stays in [0, 100] straight to
        # [0, 255] and, with no descending iteration afterwards, it stayed there
        # for the rest of the run — every loop-carried value came back `unknown`,
        # which is a manual queue rather than the sharper one soundness buys. (#3090)
        dom = IntervalDomain(8)
        cfg, transfer = _counting_loop(100)
        result = fixpoint_result(cfg, dom, transfer, entry_state=Interval(0, 0))
        assert result.converged
        assert result.states["head"] == Interval(0, 100)
        assert result.narrowing_iterations > 0

    def test_without_the_descending_phase_the_widened_extreme_survives(self):
        # The knob is what recovers it: with narrowing_passes=0 the engine is
        # back to returning the extremal bound widening extrapolated to. (#3090)
        dom = IntervalDomain(8)
        cfg, transfer = _counting_loop(100)
        coarse = fixpoint_result(
            cfg, dom, transfer, entry_state=Interval(0, 0), narrowing_passes=0
        )
        assert coarse.states["head"] == Interval(0, dom.max)
        assert coarse.narrowing_iterations == 0

    def test_the_domains_own_narrowing_is_the_one_applied(self):
        # `narrow` is part of the Lattice interface, not an engine-internal rule:
        # a domain that declines to descend keeps its widened head, while the
        # inherited default recovers the bound. (#3090)
        cfg = CFG("entry", {"entry": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, state: int) -> int:
            if node == "body" and state != _BOT:
                return min(state + 1, 2)
            return state

        recovered = fixpoint(cfg, _BoundDomain(), transfer, entry_state=0,
                             widening_delay=0)
        declined = fixpoint(cfg, _NoDescentDomain(), transfer, entry_state=0,
                            widening_delay=0)
        assert recovered["head"] == 2
        assert declined["head"] == _TOP

    def test_lattice_declares_narrow_with_a_sound_default(self):
        # The protocol declared bottom/join/leq/widen and no narrow, so the
        # capability was absent at the interface level and every domain that
        # subclasses Lattice was stuck with widening's over-approximation. The
        # default descends to the recomputed value and never climbs back. (#3090)
        assert hasattr(Lattice, "narrow")
        dom = SignDomain()
        assert dom.narrow(TOP, "pos") == "pos"
        assert dom.narrow("pos", TOP) == "pos"

    def test_a_capped_run_is_not_narrowed(self):
        # Descending is only sound from a real post-fixpoint: a run the backstop
        # stopped holds states that are not above the least fixpoint, and
        # tightening those would manufacture a proof. (#3090)
        class _UnboundedDomain(Lattice[int]):
            """Infinite height with a widening that does not extrapolate."""

            def bottom(self) -> int:
                return 0

            def join(self, x: int, y: int) -> int:
                return max(x, y)

            def leq(self, x: int, y: int) -> bool:
                return x <= y

            def widen(self, old: int, new: int) -> int:
                return self.join(old, new)

        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})
        result = fixpoint_result(
            cfg,
            _UnboundedDomain(),
            lambda n, s: s + 1 if n == "body" else s,
            entry_state=1,
            max_iterations=50,
        )
        assert not result.converged
        assert result.narrowing_iterations == 0


class TestWideningDelay:
    def test_a_bounded_loop_settles_before_widening_fires(self):
        # Widening fired on the loop head's first revisit, so a loop that runs
        # twice was extrapolated to ⊤ although its exact bound was one join away.
        # Joining for the first `widening_delay` visits reaches that fixpoint with
        # no widening at all — and no narrowing needed to repair it. (#3090)
        cfg = CFG("entry", {"entry": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, state: int) -> int:
            if node == "body" and state != _BOT:
                return min(state + 1, 2)
            return state

        eager = fixpoint(cfg, _BoundDomain(), transfer, entry_state=0,
                         widening_delay=0, narrowing_passes=0)
        delayed = fixpoint(cfg, _BoundDomain(), transfer, entry_state=0,
                           narrowing_passes=0)
        assert eager["head"] == _TOP
        assert delayed["head"] == 2

    def test_the_delay_still_terminates_an_infinite_ascent(self):
        # The delay is a precision measure, not a termination one: a counter that
        # never stops growing must still be widened to ⊤ and converge, rather than
        # run to the max_iterations backstop. (#3090)
        cfg = CFG("entry", {"entry": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, state: int) -> int:
            if node == "body" and state != _BOT:
                return state + 1
            return state

        result = fixpoint_result(cfg, _BoundDomain(), transfer, entry_state=0,
                                 max_iterations=500)
        assert result.converged
        assert result.states["head"] == _TOP


class TestSignDomain:
    def test_of(self):
        assert SignDomain.of(-3) == "neg"
        assert SignDomain.of(0) == "zero"
        assert SignDomain.of(5) == "pos"

    def test_lattice_laws(self):
        d = SignDomain()
        assert d.join("bottom", "pos") == "pos"
        assert d.join("pos", "neg") == TOP
        assert d.leq("bottom", "pos") and d.leq("pos", TOP)
        assert not d.leq("pos", "neg")


# ── Branch-condition refinement (#3087) ──────────────────────────────────

from audit_core.logic.absint.engine import Condition


class _GuardedIntervals(IntervalDomain):
    """The interval domain plus the ``Refinable.assume`` hook, over one variable.

    The domain modules are refined separately; this is the smallest ``assume``
    that exercises the engine seam: guards on ``x`` narrow the interval, a guard
    on anything else (or against another variable) is uninterpretable here and
    must leave the state alone rather than guess. (#3087)
    """

    def assume(self, state: Interval, condition: Condition) -> Interval:
        if state.is_empty or condition.lhs != "x" or not isinstance(condition.rhs, int):
            return state
        lo, hi, bound = state.lo, state.hi, condition.rhs
        if condition.op == ">":
            lo = max(lo, bound + 1)
        elif condition.op == ">=":
            lo = max(lo, bound)
        elif condition.op == "<":
            hi = min(hi, bound - 1)
        elif condition.op == "<=":
            hi = min(hi, bound)
        elif condition.op == "==":
            lo, hi = max(lo, bound), min(hi, bound)
        else:
            return state
        return Interval(lo, hi) if lo <= hi else self.bottom()


class _ZoneShapedAssume(IntervalDomain):
    """A domain carrying the *other* ``assume`` — ``ZoneDomain``'s relational one."""

    def assume(self, z, a, b, c=0):  # noqa: ANN001 — deliberately the zone shape
        raise AssertionError("a domain-specific assume must never be called as a refiner")


def _branch_cfg(then_guard: Condition, else_guard: Condition | None = None) -> CFG:
    """``start`` branching into a guarded ``then`` and its complementary ``els``."""
    negated = else_guard if else_guard is not None else then_guard.negate()
    conditions: dict = {("start", "then"): then_guard}
    if negated is not None:
        conditions[("start", "els")] = negated
    return CFG("start", {"start": ("then", "els")}, conditions)


class TestBranchConditions:
    def test_guard_narrows_the_state_on_the_edge_it_labels(self):
        # `require(x > 0)` is where a Solidity protocol states its invariant, and
        # the engine had no way to express it: with only a node-indexed transfer
        # both arms of the branch saw the unrefined join, so a guarded variable
        # was analysed at full range and nothing downstream could be proven. (#3087)
        cfg = _branch_cfg(Condition("x", ">", 0))
        dom = _GuardedIntervals(8)
        states = fixpoint(cfg, dom, lambda n, s: s, entry_state=Interval(0, 255))
        assert states["then"] == Interval(1, 255)
        assert states["els"] == Interval(0, 0)  # the negated guard, on the other edge

    def test_conjunction_on_one_edge_applies_every_conjunct(self):
        # `require(x > 0 && x < 10)` is one edge carrying two guards; refining by
        # only the first would leave the site provable-looking but under-narrowed. (#3087)
        cfg = CFG(
            "start",
            {"start": ("then",)},
            {("start", "then"): (Condition("x", ">", 0), Condition("x", "<", 10))},
        )
        states = fixpoint(cfg, _GuardedIntervals(8), lambda n, s: s, Interval(0, 255))
        assert states["then"] == Interval(1, 9)

    def test_uninterpretable_guard_leaves_the_state_unrefined(self):
        # A domain returns the state unchanged for a condition it cannot read
        # (here `x <= balance`, relational). Sound by default, precise where it
        # can be — never a narrowing the domain cannot justify. (#3087)
        cfg = CFG("start", {"start": ("then",)}, {("start", "then"): Condition("x", "<=", "bal")})
        states = fixpoint(cfg, _GuardedIntervals(8), lambda n, s: s, Interval(0, 255))
        assert states["then"] == Interval(0, 255)

    def test_unsatisfiable_guard_is_bottom_and_a_dead_edge(self):
        # x is exactly 0 on entry, so the `x > 0` arm is unreachable: refinement
        # yields ⊥ and the branch is reported dead — the free dead-branch signal
        # that only exists once edges can refine. (#3087)
        cfg = _branch_cfg(Condition("x", ">", 0))
        result = fixpoint_result(cfg, _GuardedIntervals(8), lambda n, s: s, Interval(0, 0))
        assert result.states["then"] == _GuardedIntervals(8).bottom()
        assert result.states["els"] == Interval(0, 0)
        assert result.dead_edges == (("start", "then"),)

    def test_dead_edges_withheld_when_nothing_refines(self):
        # No refinement ran, so "no dead branches" was never established: reporting
        # () would read as a clean result the analysis did not earn. (#3087)
        cfg = _branch_cfg(Condition("x", ">", 0))
        result = fixpoint_result(cfg, SignDomain(), lambda n, s: s, entry_state="pos")
        assert result.dead_edges is None
        assert result.states["then"] == "pos"  # a domain without assume still runs

    def test_dead_edges_withheld_when_the_backstop_stopped_the_run(self):
        # Mid-run an out-state is still ascending, so a ⊥ there means "not reached
        # yet", not "unreachable" — a capped run must not emit dead branches even
        # though the same CFG yields one at its post-fixpoint. (#3087, #3085)
        cfg = _branch_cfg(Condition("x", ">", 0))
        dom = _GuardedIntervals(8)
        capped = fixpoint_result(cfg, dom, lambda n, s: s, Interval(0, 0), max_iterations=1)
        assert not capped.converged
        assert capped.dead_edges is None
        assert fixpoint_result(cfg, dom, lambda n, s: s, Interval(0, 0)).dead_edges

    def test_domain_specific_assume_is_not_mistaken_for_a_refiner(self):
        # `assume` predates the refinement protocol: ZoneDomain's is the relational
        # `assume(z, a, b, c)`. Calling that with a Condition would raise in the
        # middle of a fixpoint, so the shape is probed and such a domain simply
        # goes unrefined — degrade, never crash. (#3087)
        cfg = _branch_cfg(Condition("x", ">", 0))
        result = fixpoint_result(cfg, _ZoneShapedAssume(8), lambda n, s: s, Interval(0, 255))
        assert result.states["then"] == Interval(0, 255)
        assert result.dead_edges is None

    def test_explicit_edge_filter_refines_a_domain_without_assume(self):
        # The transfer stays node-indexed; the edge concern is a separate
        # `edge_filter(src, dst, state)`, so a caller can refine edges even with a
        # domain that has no `assume` at all. (#3087)
        cfg = CFG("start", {"start": ("then", "els")})

        def only_positive(src: str, dst: str, state: Interval) -> Interval:
            return Interval(max(state.lo, 1), state.hi) if dst == "then" else state

        states = fixpoint(
            cfg, IntervalDomain(8), lambda n, s: s, Interval(0, 255),
            edge_filter=only_positive,
        )
        assert states["then"] == Interval(1, 255)
        assert states["els"] == Interval(0, 255)

    def test_fixpoint_and_fixpoint_result_agree_on_the_edge_filter(self):
        # The states-only shape must not quietly drop the refinement and hand back
        # a less precise answer than the full one. (#3087)
        cfg = _branch_cfg(Condition("x", ">=", 4))
        dom = _GuardedIntervals(8)
        result = fixpoint_result(cfg, dom, lambda n, s: s, Interval(0, 255))
        assert fixpoint(cfg, dom, lambda n, s: s, Interval(0, 255)) == result.states

    def test_loop_exit_carries_the_loop_condition(self):
        # The bound that makes a loop safe lives on its exit edge (`while (i < 10)`
        # leaves with `i >= 10`). Widening still costs the upper bound, but the
        # exit state must at least know the guard that let control out. (#3087)
        dom = _GuardedIntervals(8)
        cfg = CFG(
            "start",
            {"start": ("head",), "head": ("body", "exit"), "body": ("head",)},
            {
                ("head", "body"): Condition("x", "<", 10),
                ("head", "exit"): Condition("x", ">=", 10),
            },
        )

        def transfer(node: str, state: Interval) -> Interval:
            if node != "body" or state.is_empty:
                return state
            stepped = dom.add(state, dom.const(1)).interval
            return Interval(stepped.lo, min(stepped.hi, dom.max))

        result = fixpoint_result(cfg, dom, transfer, Interval(0, 0), max_iterations=500)
        assert result.converged
        assert result.states["exit"].lo == 10
        assert result.dead_edges == ()  # both arms are reachable — proven, not assumed


class TestCondition:
    def test_negate_inverts_the_comparison(self):
        # The else-edge of `if (x > 0)` carries `x <= 0`; building it by hand at
        # every call site is where a wrong (unsound) complement creeps in. (#3087)
        assert Condition("x", ">", 0).negate() == Condition("x", "<=", 0)
        assert Condition("x", "==", 3).negate() == Condition("x", "!=", 3)
        assert Condition("a", "<=", "b").negate() == Condition("a", ">", "b")

    def test_negate_withholds_an_operator_it_cannot_invert(self):
        # Guessing a complement for an unknown operator would drop reachable
        # states — an unsound refinement manufactures proofs, so return None. (#3087)
        assert Condition("x", "in", 0).negate() is None

    def test_conditions_on_normalises_the_edge_label(self):
        # A single condition may be given unwrapped, and an edge mapped explicitly
        # to None reads as unguarded — `.get` alone only defaults an absent key. (#3087)
        cfg = CFG(
            "a",
            {"a": ("b", "c", "d")},
            {("a", "b"): Condition("x", ">", 0), ("a", "c"): None},
        )
        assert cfg.conditions_on("a", "b") == (Condition("x", ">", 0),)
        assert cfg.conditions_on("a", "c") == ()
        assert cfg.conditions_on("a", "d") == ()


from audit_core.logic.absint.engine import (
    NON_REENTRANT,
    ContractSystem,
    EnvironmentLattice,
    StorageTransition,
    contract_fixpoint,
    transition_from_cfg,
)


def _accumulator(env: EnvironmentLattice[Interval], cap: int):
    """`deposit()`: `total += 10`, saturating at *cap* — a bounded accumulator."""

    def post(pre: dict[str, Interval]) -> dict[str, Interval]:
        total = env.cell(pre, "total")
        if total.is_empty:
            return {}
        return {"total": Interval(min(total.lo + 10, cap), min(total.hi + 10, cap))}

    return post


class TestEnvironmentLattice:
    def test_lifts_a_domain_pointwise_over_storage_cells(self):
        # A contract's abstract state is one abstract value per storage cell; the
        # engine only had lattices over a single value, so there was nothing to run
        # a contract-level fixpoint in. Join/order/widening lift cellwise. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        joined = env.join(
            {"a": Interval(0, 1)}, {"a": Interval(4, 4), "b": Interval(5, 5)})
        assert joined == {"a": Interval(0, 4), "b": Interval(5, 5)}
        assert env.leq({"a": Interval(1, 2)}, {"a": Interval(0, 4)})
        assert not env.leq({"a": Interval(0, 4)}, {"a": Interval(1, 2)})
        widened = env.widen({"a": Interval(0, 1)}, {"a": Interval(0, 2)})
        assert widened == {"a": Interval(0, 255)}

    def test_absent_and_null_cells_read_as_bottom(self):
        # ⊥ is the empty environment, and a cell mapped explicitly to None (an
        # environment rebuilt from an artifact) must read the same as an absent
        # one — `.get(name, bottom)` alone only defaults an *absent* key. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        assert env.bottom() == {}
        assert env.cell({}, "a") == IntervalDomain(8).bottom()
        assert env.cell({"a": None}, "a") == IntervalDomain(8).bottom()
        assert env.join({"a": None}, {"a": Interval(2, 2)}) == {"a": Interval(2, 2)}
        assert env.leq({}, {"a": Interval(0, 1)})

    def test_guard_lift_refines_a_cell_but_not_a_relation(self):
        # `require(x <= 10)` on a storage cell must narrow that cell through the
        # lift, while `amount <= balance` is a *relation* a pointwise domain cannot
        # hold — refining either cell by it would be a guess. (#3096)
        env = EnvironmentLattice(_GuardedIntervals(8))
        refined = env.assume({"x": Interval(0, 255)}, Condition("x", "<=", 10))
        assert refined == {"x": Interval(0, 10)}
        assert env.assume(
            {"x": Interval(0, 255)}, Condition("x", "<=", "y")
        ) == {"x": Interval(0, 255)}

    def test_inner_fixpoint_runs_over_the_environment_domain(self):
        # The intra-procedural engine has to run *unchanged* over storage
        # environments — that is what makes it the inner loop of the contract
        # fixpoint rather than a separate analysis. (#3096)
        env = EnvironmentLattice(_GuardedIntervals(8))
        cfg = CFG(
            "start",
            {"start": ("then", "els")},
            {
                ("start", "then"): Condition("x", ">", 0),
                ("start", "els"): Condition("x", "<=", 0),
            },
        )
        states = fixpoint(cfg, env, lambda n, s: s, {"x": Interval(0, 255)})
        assert states["then"] == {"x": Interval(1, 255)}
        assert states["els"] == {"x": Interval(0, 0)}


class TestContractFixpoint:
    def test_joins_every_entry_point_into_a_storage_invariant(self):
        # A CFG fixpoint from one start node yields facts about values inside one
        # function body; a *contract* invariant is what survives every entry point
        # called in any order from any reachable state. Only the transition-system
        # fixpoint produces `total <= 100` here — no per-function run can. (#3096)
        dom = IntervalDomain(8)
        env = EnvironmentLattice(dom)
        system = ContractSystem((
            StorageTransition("deposit", _accumulator(env, 100), writes=("total",)),
            StorageTransition(
                "withdrawAll", lambda pre: {"total": Interval(0, 0)}, writes=("total",)),
        ))
        result = contract_fixpoint(system, env, {"total": Interval(0, 0)})
        assert result.converged
        assert result.invariant == {"total": Interval(0, 100)}
        assert result.narrowing_rounds >= 1  # widening's ⊤ was recovered

    def test_a_cell_no_transition_mentions_keeps_its_value(self):
        # The frame rule: a partial post-image leaves untouched storage alone, so a
        # summary only has to describe what it writes. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        system = ContractSystem((
            StorageTransition(
                "bump", lambda pre: {"a": Interval(1, 1)}, writes=("a",)),
        ))
        result = contract_fixpoint(
            system, env, {"a": Interval(0, 0), "b": Interval(7, 7)})
        assert result.invariant == {"a": Interval(0, 1), "b": Interval(7, 7)}

    def test_declared_write_with_no_post_value_is_unknown_not_unchanged(self):
        # A summary that declares it writes `total` and then reports no value for it
        # must leave the cell ⊤. Reading the omission as "unchanged" would turn a
        # summary that quietly dropped a write into a conservation proof — the
        # "empty ≠ clean" rule, at the transition boundary. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        system = ContractSystem((
            StorageTransition("mint", lambda pre: {}, writes=("total",)),
        ))
        result = contract_fixpoint(system, env, {"total": Interval(0, 0)})
        assert result.invariant == {"total": Interval(0, 255)}
        assert any("total" in d for d in result.degraded)

    def test_null_post_value_for_a_declared_write_is_unknown_too(self):
        # A post-image that maps a declared write to an explicit null reports no
        # value for it. Reading the null as ⊥ would make the cell *unreachable* —
        # every property over it vacuously true — and it slips past a
        # missing-key check, which only sees an absent key. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        system = ContractSystem((
            StorageTransition("mint", lambda pre: {"total": None}, writes=("total",)),
        ))
        result = contract_fixpoint(system, env, {"total": Interval(0, 0)})
        assert result.invariant == {"total": Interval(0, 255)}
        assert any("total" in d for d in result.degraded)

    def test_post_image_that_raises_degrades_to_top(self):
        # A transition abstraction that blows up must over-approximate, not abort
        # the run — and with no declared write set the sound over-approximation is
        # every tracked cell. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        def boom(pre: dict[str, Interval]) -> dict[str, Interval]:
            raise RuntimeError("no summary")

        system = ContractSystem((StorageTransition("boom", boom),))
        result = contract_fixpoint(system, env, {"total": Interval(0, 0)})
        assert result.invariant == {"total": Interval(0, 255)}
        assert result.degraded and "boom" in result.degraded[0]

    def test_reentrancy_assumption_changes_the_claim_and_is_recorded(self):
        # An external call mid-transition means another entry point may run before
        # this one finishes. Sound: every cell any transition writes is ⊤ there.
        # The tighter bound is only available under the non-reentrant fragment, and
        # a result that rests on that assumption must say so. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        transitions = (
            StorageTransition("deposit", _accumulator(env, 100), writes=("total",)),
            StorageTransition(
                "harvest", lambda pre: {}, writes=(), external_call=True),
        )
        sound = contract_fixpoint(
            ContractSystem(transitions), env, {"total": Interval(0, 0)})
        assert sound.invariant == {"total": Interval(0, 255)}
        assert sound.reentry_points == ("harvest",)
        assert "reentry point" in sound.notes

        assumed = contract_fixpoint(
            ContractSystem(transitions, reentrancy=NON_REENTRANT),
            env,
            {"total": Interval(0, 0)},
        )
        assert assumed.invariant == {"total": Interval(0, 100)}
        assert "non-reentrant fragment" in assumed.notes

    def test_capped_run_is_not_an_invariant(self):
        # A run the round cap stopped holds no post-fixpoint, so its state is
        # whatever the last round happened to contain — it must not be handed out
        # as a proven invariant. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        system = ContractSystem((
            StorageTransition("deposit", _accumulator(env, 250), writes=("total",)),
        ))
        result = contract_fixpoint(
            system, env, {"total": Interval(0, 0)}, max_rounds=2)
        assert not result.converged
        assert result.invariant is None
        assert result.rounds == 2

    def test_domain_with_no_top_withholds_instead_of_guessing(self):
        # A havoc needs ⊤, and `Lattice` does not require one. Substituting ⊥ would
        # read as *unreachable* — a vacuous proof of everything over the cell — so
        # the run reports that it established nothing. (#3096)
        env = EnvironmentLattice(_BoundDomain())
        system = ContractSystem((
            StorageTransition("mint", lambda pre: {}, writes=("n",)),
        ))
        result = contract_fixpoint(system, env, {"n": 0})
        assert not result.converged
        assert result.invariant is None
        assert any("⊤" in d for d in result.degraded)


class TestTransitionFromCFG:
    def test_projects_a_body_onto_storage_and_drops_its_locals(self):
        # Point 2 of the framing: a transition's abstract semantics *is* the
        # existing intra-procedural fixpoint over its body, projected onto storage
        # at exit. A local the body introduced is not contract state. (#3096)
        dom = IntervalDomain(8)
        env = EnvironmentLattice(dom)

        def transfer(node: str, state: dict[str, Interval]) -> dict[str, Interval]:
            if node != "body":
                return state
            stepped = dom.add(env.cell(state, "total"), dom.const(1)).interval
            return {**state, "tmp": stepped, "total": stepped}

        cfg = CFG("entry", {"entry": ("body",), "body": ("exit",)})
        t = transition_from_cfg("bump", cfg, env, transfer, writes=("total",))
        assert t.post({"total": Interval(0, 0)}) == {"total": Interval(1, 1)}

    def test_capped_body_yields_no_post_image(self):
        # The states of a capped inner run are not a post-fixpoint; projecting them
        # out as a summary would launder a stopped analysis into a contract fact.
        # No post-image, and the contract layer over-approximates instead. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        cfg = CFG("entry", {"entry": ("body",), "body": ("exit",)})
        t = transition_from_cfg(
            "bump", cfg, env, lambda n, s: s, writes=("total",), max_iterations=1)
        assert t.post({"total": Interval(0, 0)}) is None

        result = contract_fixpoint(
            ContractSystem((t,)), env, {"total": Interval(0, 0)})
        assert result.invariant == {"total": Interval(0, 255)}
        assert result.degraded

    def test_body_with_no_return_point_yields_no_post_image(self):
        # A body the analysis never leaves (`while (true)`) has no exit state to
        # project — withheld rather than joined out of the loop nodes. (#3096)
        env = EnvironmentLattice(IntervalDomain(8))
        cfg = CFG("head", {"head": ("body",), "body": ("head",)})
        t = transition_from_cfg("spin", cfg, env, lambda n, s: s, writes=())
        assert t.post({"total": Interval(0, 0)}) is None


class TestIntervalNarrowing:
    """`Lattice` gained `narrow` with the descending phase (#3090), but neither
    `IntervalDomain` nor the point-wise `_EnvDomain` lift grew the companion —
    so the interval domain silently stopped satisfying the protocol it is passed
    as, and `interval_scan` could not run a descending phase at all."""

    def _d(self):
        from audit_core.logic.absint.interval import IntervalDomain
        return IntervalDomain(8)

    def test_widened_bound_is_recovered(self):
        from audit_core.logic.absint.interval import Interval
        d = self._d()
        # widen pushed hi to max; the next iterate says 10, so hi may come back.
        assert d.narrow(Interval(0, d.max), Interval(3, 10)) == Interval(3, 10)

    def test_real_bound_is_not_moved_outward(self):
        from audit_core.logic.absint.interval import Interval
        d = self._d()
        # Neither bound was extrapolated, so narrowing must be a no-op — a
        # descending phase may only recover precision, never lose soundness.
        assert d.narrow(Interval(4, 9), Interval(1, 20)) == Interval(4, 9)

    def test_narrow_never_widens(self):
        from audit_core.logic.absint.interval import Interval
        d = self._d()
        old = Interval(0, d.max)
        got = d.narrow(old, Interval(2, 7))
        assert d.leq(got, old), "narrowing must stay below the post-fixpoint"

    def test_empty_operands(self):
        from audit_core.logic.absint.interval import Interval
        d = self._d()
        assert d.narrow(d.bottom(), Interval(1, 2)) == Interval(1, 2)
        assert d.narrow(Interval(1, 2), d.bottom()) == Interval(1, 2)

    def test_env_domain_satisfies_the_lattice_protocol(self):
        """`_EnvDomain` is handed to `fixpoint_result` as a `Lattice`; a missing
        member makes that a lie only mypy could see."""
        from audit_core.phases.p3_automated_triage.interval_scan import _EnvDomain
        d = _EnvDomain(8)
        for member in ("bottom", "join", "leq", "widen", "narrow"):
            assert callable(getattr(d, member, None)), f"_EnvDomain lacks {member}"

    def test_env_narrow_is_point_wise(self):
        from audit_core.logic.absint.interval import Interval
        from audit_core.phases.p3_automated_triage.interval_scan import _EnvDomain
        d = _EnvDomain(8)
        old = {"a": Interval(0, 255), "b": Interval(4, 9)}
        new = {"a": Interval(3, 10), "b": Interval(1, 20)}
        assert d.narrow(old, new) == {"a": Interval(3, 10), "b": Interval(4, 9)}
