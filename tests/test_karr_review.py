"""Karr affine-equality domain — conservation and accounting invariants (#3098)."""

from __future__ import annotations

from fractions import Fraction

from audit_core.logic.absint import invariant_synth
from audit_core.logic.absint.engine import CFG, Condition, fixpoint_result
from audit_core.logic.absint.karr import (
    Affine,
    KarrDomain,
    affine_seeds,
    parse_affine,
)

#: Three states of a two-holder token. Every pair's *sum* moves, so the pairwise
#: miner has nothing to report, but every state satisfies the supply law.
_SUPPLY_SAMPLES = [
    {"totalSupply": 100, "alice": 60, "bob": 40},
    {"totalSupply": 100, "alice": 30, "bob": 70},
    {"totalSupply": 150, "alice": 50, "bob": 100},
]


def _supply_domain() -> KarrDomain:
    return KarrDomain(["totalSupply", "alice", "bob"])


class TestAffineEqualitiesNothingElseComputed:
    def test_three_variable_conservation_law_the_pairwise_miner_cannot_see(self):
        # `totalSupply == alice + bob` is *the* invariant an inflation or
        # burn-without-debit bug breaks, and nothing in the repo could state it:
        # `invariant_synth.conservation` tests whether a *pair* sums to a
        # constant, so it reports nothing at all here, and the relation over
        # three variables was simply not representable. (#3098)
        assert invariant_synth.conservation(_SUPPLY_SAMPLES) == []

        dom = _supply_domain()
        hull = dom.from_samples(_SUPPLY_SAMPLES)
        assert hull.constraints() == ["totalSupply == alice + bob"]
        assert dom.conserves(hull, "totalSupply", ["alice", "bob"])

    def test_relation_with_a_coefficient_other_than_one(self):
        # `assets == 2*shares` is an affine equality with a non-unit coefficient.
        # The sample-based passes only ever test `a + b == k` and `a - b == k`,
        # both of which move here, so an exchange-rate law read as conserved by
        # the protocol went entirely unstated. (#3098)
        samples = [{"shares": 10, "assets": 20}, {"shares": 25, "assets": 50}]
        assert invariant_synth.conservation(samples) == []
        assert invariant_synth.differences(samples) == []

        dom = KarrDomain(["shares", "assets"])
        hull = dom.from_samples(samples)
        assert hull.constraints() == ["2*shares == assets"]
        assert dom.entails(hull, {"assets": 1, "shares": -2}, 0)

    def test_constant_product_is_recorded_unknown_not_approximated(self):
        # `k := reserve0 * reserve1` is outside an affine domain. The write still
        # has to land — leaving k's old equality standing would be a false proof —
        # so the target is havocked and the relation is handed to the fuzz lane
        # instead of being approximated by something the domain could then
        # "prove". (#3098)
        assert parse_affine("reserve0 * reserve1") is None
        assert parse_affine("totalAssets / totalShares") is None
        assert parse_affine("a - - b") is None
        assert parse_affine("a +") is None

        dom = KarrDomain(["k", "reserve0", "reserve1"])
        pinned = dom.assign_const(dom.top(), "k", 0)
        after = dom.assign_expr(pinned, "k", "reserve0 * reserve1")
        assert after.constraints() == []  # the stale `k == 0` did not survive
        assert after.unknown == ("k := reserve0 * reserve1",)
        assert not dom.entails(after, {"k": 1}, 0)

    def test_affine_expression_assignment_is_modelled_exactly(self):
        dom = KarrDomain(["total", "a", "b"])
        state = dom.assign_expr(dom.top(), "total", "a + 2*b - 3")
        assert dom.entails(state, {"total": 1, "a": -1, "b": -2}, -3)
        assert state.unknown == ()


class TestKarrLattice:
    def test_join_keeps_only_the_relation_both_branches_entail(self):
        # One branch pins `a == 1`, the other `a == 2`; the merge must keep the
        # affine hull — here nothing about `a` alone — never a branch-local
        # equality that would read as an invariant of the whole function. (#3098)
        dom = KarrDomain(["a", "b"])
        left = dom.constrain(dom.assign_const(dom.top(), "a", 1), {"b": 1}, 1)
        right = dom.constrain(dom.assign_const(dom.top(), "a", 2), {"b": 1}, 2)
        merged = dom.join(left, right)
        assert not dom.entails(merged, {"a": 1}, 1)
        assert dom.entails(merged, {"a": 1, "b": -1}, 0)  # the shared relation survives

    def test_leq_is_row_space_inclusion(self):
        dom = KarrDomain(["a", "b"])
        pinned = dom.constrain(dom.top(), {"a": 1, "b": -1}, 0)
        assert dom.leq(dom.bottom(), pinned) and dom.leq(pinned, dom.top())
        assert not dom.leq(dom.top(), pinned)
        assert dom.join(dom.bottom(), pinned) == pinned

    def test_widening_needs_no_extrapolation_so_the_loop_invariant_survives(self):
        # The domain has finite height, so `widen` is `join` and the fixpoint
        # terminates without throwing anything away. An interval or zone domain
        # widens the growing bound to infinity and the loop-carried accounting
        # relation is gone for the rest of the run; here `deposits == shares`
        # comes out of the loop head intact while the entry values do not. (#3098)
        dom = KarrDomain(["deposits", "shares"])
        entry = dom.constrain(
            dom.constrain(dom.top(), {"deposits": 1}, 0), {"shares": 1}, 0)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, state: Affine) -> Affine:
            if node != "body":
                return state
            return dom.shift(dom.shift(state, "deposits", 1), "shares", 1)

        result = fixpoint_result(cfg, dom, transfer, entry, max_iterations=500)
        assert result.converged
        assert result.iterations < 20
        head = result.states["head"]
        assert dom.entails(head, {"deposits": 1, "shares": -1}, 0)
        assert not dom.entails(head, {"deposits": 1}, 0)

    def test_contradictory_equalities_are_bottom(self):
        # `a == 1` and `a == 2` cannot both hold: the system reduces to `0 == 1`,
        # which is ⊥. Returning a satisfiable-looking state there would let a
        # proof rest on an unreachable one. (#3098)
        dom = KarrDomain(["a"])
        state = dom.constrain(dom.constrain(dom.top(), {"a": 1}, 1), {"a": 1}, 2)
        assert state.is_empty
        assert str(state) == "⊥"

    def test_unknown_relations_survive_a_merge(self):
        # The non-linear relation one branch gave up on is the fuzz lane's work
        # item; losing it in a join would silently drop the hand-off. (#3098)
        dom = KarrDomain(["k", "x", "y"])
        havocked = dom.assign_expr(dom.top(), "k", "x * y")
        merged = dom.join(havocked, dom.top())
        assert merged.unknown == ("k := x * y",)


class TestKarrTransfers:
    def test_invertible_update_keeps_the_relation(self):
        # `a := a + 5` is invertible, so the old value is substituted out rather
        # than projected away: `a == b` becomes `a == b + 5`, not "nothing known
        # about a". (#3098)
        dom = KarrDomain(["a", "b"])
        state = dom.constrain(dom.top(), {"a": 1, "b": -1}, 0)
        shifted = dom.shift(state, "a", 5)
        assert shifted.constraints() == ["a == b + 5"]

    def test_destructive_write_drops_the_stale_relation(self):
        # `totalSupply := 0` must not leave `totalSupply == alice + bob` standing
        # from before the write — a stale equality is exactly the false proof a
        # sound domain exists to avoid. (#3098)
        dom = _supply_domain()
        hull = dom.from_samples(_SUPPLY_SAMPLES)
        after = dom.assign_const(hull, "totalSupply", 0)
        assert not dom.conserves(after, "totalSupply", ["alice", "bob"])
        assert dom.value_of(after, "totalSupply") == 0

    def test_assignment_from_an_untracked_source_havocs_the_target(self):
        # A right-hand side the domain cannot read must havoc the target, never
        # leave its previous relation in place. (#3098)
        dom = KarrDomain(["a", "b"])
        state = dom.constrain(dom.top(), {"a": 1, "b": -1}, 0)
        assert dom.assign(state, "a", {"ghost": 1}) == dom.forget(state, "a")
        assert not dom.entails(dom.assign(state, "a", {"ghost": 1}), {"a": 1, "b": -1}, 0)

    def test_inequality_guard_is_not_read_as_an_equality(self):
        # `require(a <= b)` is not `a == b`. Refining an equality domain by it
        # would drop reachable states, i.e. manufacture proofs, so the guard
        # leaves the state unrefined — imprecise and sound. (#3098)
        dom = KarrDomain(["a", "b"])
        assert dom.assume(dom.top(), Condition("a", "<=", "b")) == dom.top()
        assert dom.assume(dom.top(), Condition("a", "!=", "b")) == dom.top()
        equal = dom.assume(dom.top(), Condition("a", "==", "b"))
        assert dom.entails(equal, {"a": 1, "b": -1}, 0)
        assert dom.assume(dom.top(), Condition("a", "==", "a")) == dom.top()

    def test_untracked_variable_degrades_instead_of_raising(self):
        # A state sample gaining a field must not crash the analysis: a guard
        # naming an untracked variable is dropped (a guard only shrinks the
        # state, so forgetting one is sound) and a query over it is not a proof.
        # (#3098)
        dom = KarrDomain(["a"])
        assert dom.constrain(dom.top(), {"a": 1, "ghost": -1}, 0) == dom.top()
        assert dom.forget(dom.top(), "ghost") == dom.top()
        assert not dom.entails(dom.top(), {"ghost": 1}, 0)


class TestKarrQueries:
    def test_entails_withholds_on_an_unreachable_state(self):
        # Every relation holds vacuously of ⊥, but a consumer asking `entails` is
        # asking "may I drop this candidate?" — a degenerate abstraction that
        # collapsed to ⊥ must not discharge the whole pool. Empty is not clean.
        # (#3098)
        dom = _supply_domain()
        assert not dom.entails(dom.bottom(), {"totalSupply": 1}, 0)
        assert not dom.conserves(dom.bottom(), "totalSupply", ["alice", "bob"])
        assert dom.leq(dom.bottom(), dom.top())  # the lattice order is unaffected

    def test_conserves_rejects_a_repeated_name(self):
        # `total == total + alice` is not the conservation law it looks like;
        # answering it from the same column twice would report a proof of
        # something nobody asked. (#3098)
        dom = _supply_domain()
        hull = dom.from_samples(_SUPPLY_SAMPLES)
        assert not dom.conserves(hull, "totalSupply", ["totalSupply", "alice"])
        assert not dom.conserves(hull, "totalSupply", ["alice", "alice"])

    def test_no_samples_is_bottom_not_top(self):
        # "empty ≠ clean": zero observed states must not read as "every equality
        # holds everywhere" — that is ⊤'s meaning, and ⊥ is the honest one.
        # (#3098)
        dom = _supply_domain()
        assert dom.from_samples([]).is_empty
        assert affine_seeds(dom.from_samples([])) == []

    def test_sampled_hull_seeds_are_candidates_not_proofs(self):
        # A hull read off observed states held on the states that were sampled —
        # exactly a mined candidate, and it must reach the Houdini filter as one.
        # Only a fixpoint over a transition abstraction arrives already proven.
        # (#3098)
        dom = _supply_domain()
        hull = dom.from_samples(_SUPPLY_SAMPLES)
        [seed] = affine_seeds(hull)
        assert seed["invariant"] == "totalSupply == alice + bob"
        assert seed["verified"] is False and seed["confidence"] == "low"

        [proven] = affine_seeds(hull, established=True)
        assert proven["verified"] is True and proven["confidence"] == "high"

    def test_predicates_read_as_accounting_laws(self):
        # The rows are rendered as the equality an auditor would write, with the
        # negative side moved right and integer coefficients — a report carrying
        # `a - 1/2*b == 0` is a row of a matrix, not a finding. (#3098)
        dom = KarrDomain(["a", "b"])
        assert dom.constrain(dom.top(), {"a": 1, "b": -1}, -5).constraints() \
            == ["a == b - 5"]
        assert dom.constrain(dom.top(), {"a": 1, "b": 1}, 100).constraints() \
            == ["a + b == 100"]
        assert dom.constrain(dom.top(), {"a": Fraction(1, 2), "b": -1}, 0) \
            .constraints() == ["a == 2*b"]
        assert dom.top().constraints() == [] and str(dom.top()) == "⊤"
