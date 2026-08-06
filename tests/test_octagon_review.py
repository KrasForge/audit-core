"""Octagon domain — sum bounds as a zone over a doubled variable set (#3351)."""

from __future__ import annotations

from math import inf

import pytest

from audit_core.logic.absint.engine import CFG, Condition, fixpoint_result
from audit_core.logic.absint.houdini import (
    HOLDS,
    PROVEN,
    REFUTED,
    UNDECIDED,
    UNKNOWN,
    VIOLATED,
    IntervalLane,
    Transition,
    filter_candidates,
    havoc_transition,
    parse_candidate,
)
from audit_core.logic.absint.interval import Interval
from audit_core.logic.absint.octagon import (
    MAX_PACK_VARIABLES,
    Octagon,
    OctagonDomain,
    VariablePack,
    derive_sum_bounds,
    mine_sum_bounds,
    pack_from_custody,
    sum_bound_seeds,
)
from audit_core.logic.absint.zone import ZoneDomain

_PACK = ["userShares", "fees", "totalShares"]

#: A vault whose supply is fixed at 100 and whose two claims never oversubscribe
#: it. `userShares + fees <= totalShares` holds on every one of these states.
_SOLVENT = [
    {"userShares": 60, "fees": 10, "totalShares": 100},
    {"userShares": 30, "fees": 40, "totalShares": 100},
    {"userShares": 80, "fees": 5, "totalShares": 100},
]
#: The mutant: fees accrue on top of a fully subscribed supply, so the claims
#: sum past it. Nothing else about the shape of the samples changed.
_INSOLVENT = [
    {"userShares": 100, "fees": 10, "totalShares": 100},
    {"userShares": 95, "fees": 30, "totalShares": 100},
    {"userShares": 100, "fees": 25, "totalShares": 100},
]


def _shares_domain() -> OctagonDomain:
    return OctagonDomain(_PACK)


class TestOctagonExpressesSums:
    def test_sum_bound_the_zone_domain_cannot_represent(self):
        # A zone is the conjunction of `v_i - v_j <= c`: it has no cell for a
        # sum, so over the same samples it bounds each claim against the supply
        # and never their total. The octagon reads `userShares + fees <= 85`
        # straight off the doubled matrix. (#3351)
        zone = ZoneDomain(_PACK)
        z = zone.from_samples(_SOLVENT)
        assert zone.entails(z, "userShares", "totalShares")  # each claim is ordered
        assert zone.entails(z, "fees", "totalShares")
        # …and the two orderings together still permit `userShares + fees == 160`.
        assert zone.upper(z, "userShares") + zone.upper(z, "fees") == 120

        dom = _shares_domain()
        o = dom.from_samples(_SOLVENT)
        assert dom.bound_sum(o, "userShares", "fees") == 85
        assert dom.entails_sum(o, "userShares", "fees", 85)
        assert not dom.entails_sum(o, "userShares", "fees", 84)

    def test_the_accounting_relation_holds_on_the_fixture(self):
        # The headline shape: `userShares + fees <= totalShares`. It is a THREE
        # variable relation, so it is outside `±v_i ± v_j <= c` and is decided
        # through the constant separating the sides — the derived sum bound 85
        # against the derived `totalShares >= 100`. (#3351)
        dom = _shares_domain()
        o = dom.from_samples(_SOLVENT)
        assert dom.decide_sum(o, "userShares", "fees", "totalShares") == HOLDS

    def test_the_mutant_is_refuted_not_merely_undecided(self):
        # On the mutant the minimum observed total is 125 and the supply never
        # exceeds 100, so the relation is not just unproven — the octagon says it
        # is violated on the observed states. (#3351)
        dom = _shares_domain()
        o = dom.from_samples(_INSOLVENT)
        assert dom.decide_sum(o, "userShares", "fees", "totalShares") == VIOLATED
        assert dom.lower_sum(o, "userShares", "fees") == 110
        assert dom.upper(o, "totalShares") == 100

    def test_guard_establishes_a_sum_bound_top_does_not(self):
        # Most bounds in Solidity are *established* by a require, so ⊤ must not
        # read as "the sum is bounded". (#3351)
        dom = _shares_domain()
        assert dom.bound_sum(dom.top(), "userShares", "fees") == inf
        o = dom.assume_sum(dom.top(), "userShares", "fees", 100)
        assert dom.entails_sum(o, "userShares", "fees", 100)
        assert not dom.entails_sum(o, "userShares", "fees", 99)

    def test_a_sum_guard_is_written_to_both_coherent_cells(self):
        # `a + b <= c` and `b + a <= c` are ONE constraint in two matrix cells,
        # and closure cannot derive either from the other — there is no path.
        # Writing only one would make the relation readable in one argument order
        # and invisible in the other. (#3351)
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 100)
        assert dom.bound_sum(o, "userShares", "fees") == 100
        assert dom.bound_sum(o, "fees", "userShares") == 100

    def test_closure_derives_a_sum_bound_from_a_guard_and_an_ordering(self):
        # `userShares + fees <= 100` and `totalShares <= userShares` entail
        # `totalShares + fees <= 100`: a bound no guard wrote down, derived by
        # the same Floyd-Warshall pass the zone uses. (#3351)
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 100)
        o = dom.assume_diff(o, "totalShares", "userShares", 0)
        assert dom.entails_sum(o, "totalShares", "fees", 100)

    def test_contradictory_sum_guards_are_empty(self):
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 10)
        o = dom.assume_sum_lower(o, "userShares", "fees", 20)
        assert o.is_empty and str(o) == "⊥"

    def test_bottom_is_undecided_not_a_vacuous_proof(self):
        # Every relation holds of an unreachable state. Reading that as HOLDS
        # would let one degenerate abstraction discharge the whole pool —
        # "empty ≠ clean", as Houdini and Karr both read it. (#3351)
        dom = _shares_domain()
        assert dom.decide_sum(dom.bottom(), "userShares", "fees", 0) == UNDECIDED
        assert sum_bound_seeds(dom.bottom(), dom) == []


class TestOctagonLattice:
    def test_join_keeps_only_the_shared_sum_bound(self):
        dom = _shares_domain()
        left = dom.assume_sum(dom.top(), "userShares", "fees", 10)
        right = dom.assume_sum(dom.top(), "userShares", "fees", 50)
        merged = dom.join(left, right)
        assert dom.bound_sum(merged, "userShares", "fees") == 50
        assert dom.bound_sum(merged, "fees", "userShares") == 50  # still coherent
        assert not dom.entails_sum(merged, "userShares", "fees", 10)

    def test_bottom_and_top_order(self):
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 10)
        assert dom.leq(dom.bottom(), o) and dom.leq(o, dom.top())
        assert not dom.leq(dom.top(), o)
        assert dom.join(dom.bottom(), o) == o

    def test_widening_terminates_on_an_infinite_ascending_loop(self):
        # The acceptance obligation, verified rather than argued: the domain has
        # infinite height, and a counter incremented forever tightens its own sum
        # bound one step at a time. The octagon does NOT define a widening — it
        # inherits the zone's, which drops any bound that grew and does not
        # re-close — so the fixpoint has to stop on its own rather than at the
        # max_iterations backstop, which would be no proof at all. (#3099, #3351)
        dom = OctagonDomain(["i", "j"])
        entry = dom.assign_const(dom.assign_const(dom.top(), "i", 0), "j", 0)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})

        def transfer(node: str, o: Octagon) -> Octagon:
            return dom.shift(dom.shift(o, "i", 1), "j", 2) if node == "body" else o

        result = fixpoint_result(cfg, dom, transfer, entry, max_iterations=500)
        assert result.converged            # NOT the backstop
        assert result.iterations < 40
        head = result.states["head"]
        assert dom.bound_sum(head, "i", "j") == inf   # the growing bound was dropped
        assert dom.lower_sum(head, "i", "j") == 0     # the stable one survived
        # `j` climbs twice as fast from the same start, so `i - j <= 0` holds at
        # every iteration and never grows. Widening only drops what grew, so an
        # ORDERING between two runaway counters survives the loop even though
        # neither counter's own bound does. (The exact ratio `j == 2*i` carries a
        # coefficient and is outside `±v_i ± v_j <= c` — that one is Karr's.)
        assert dom.bound_diff(head, "i", "j") == 0

    def test_the_termination_test_above_is_not_vacuous(self):
        # A convergence assertion is worth nothing if it would pass with the
        # widening removed. Replace `widen` with `join` — the finite-height
        # domain's widening, which the octagon is NOT — and the same loop must
        # run to the max_iterations backstop instead. That is what makes the
        # criterion "verified by a test, not by inspection". (#3351)
        class _NoWidening(OctagonDomain):
            def widen(self, old, new):
                return self.join(old, new)

        dom = _NoWidening(["i", "j"])
        entry = dom.assign_const(dom.assign_const(dom.top(), "i", 0), "j", 0)
        cfg = CFG("start", {"start": ("head",), "head": ("body",), "body": ("head",)})
        result = fixpoint_result(
            cfg, dom, lambda n, o: dom.shift(o, "i", 1) if n == "body" else o,
            entry, max_iterations=500)
        assert not result.converged

    def test_widening_alone_does_not_re_derive_the_dropped_bound(self):
        # Zone's widening leaves the matrix un-closed on purpose: re-closing can
        # re-derive a bound the widening just sent to inf, and the iteration
        # would climb forever. The octagon must inherit that, not "improve" it.
        dom = OctagonDomain(["i", "j"])
        old = dom.assume_sum(dom.top(), "i", "j", 10)
        new = dom.assume_sum(dom.top(), "i", "j", 20)
        widened = dom.widen(old, new)
        assert dom.bound_sum(widened, "i", "j") == inf
        assert not widened.zone.closed


class TestOctagonTransfers:
    def test_shift_moves_a_sum_bound_by_the_delta(self):
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 100)
        assert dom.bound_sum(dom.shift(o, "fees", 5), "userShares", "fees") == 105
        assert dom.bound_sum(dom.shift(o, "fees", -5), "userShares", "fees") == 95

    def test_a_destructive_write_forgets_both_components(self):
        # Pinning `+v` while a stale bound on `-v` still stands lets closure
        # derive `2v <= old + new` — a bound that holds of no reachable state.
        # Both components have to be forgotten before the new value goes in.
        dom = _shares_domain()
        o = dom.from_samples([{"userShares": 5, "fees": 1, "totalShares": 100}])
        assert dom.upper(o, "userShares") == 5
        o = dom.assign_const(o, "userShares", 900)
        assert dom.upper(o, "userShares") == 900
        assert dom.lower(o, "userShares") == 900
        assert dom.bound_sum(o, "userShares", "fees") == 901

    def test_assignment_keeps_the_relation_to_its_source(self):
        dom = _shares_domain()
        o = dom.assign(dom.top(), "userShares", "totalShares")
        assert dom.bound_diff(o, "userShares", "totalShares") == 0
        assert dom.bound_diff(o, "totalShares", "userShares") == 0

    def test_forget_drops_every_sum_through_the_havocked_variable(self):
        dom = _shares_domain()
        o = dom.assume_sum(dom.top(), "userShares", "fees", 100)
        assert dom.bound_sum(dom.forget(o, "fees"), "userShares", "fees") == inf

    def test_untracked_variable_degrades_instead_of_raising(self):
        # A state sample gaining a field must not crash the analysis. (#3099)
        dom = OctagonDomain(["a"])
        o = dom.assume_sum(dom.top(), "a", "ghost", 0)
        assert dom.bound_sum(o, "a", "ghost") == inf
        assert dom.forget(o, "ghost") == o
        assert dom.upper(o, "ghost") == inf and dom.lower(o, "ghost") == -inf


class TestOctagonRefinesGuards:
    def test_relational_guard_refines_on_the_engine_seam(self):
        # The Refinable protocol (#3087): the engine discovers `assume(state,
        # Condition)` at run time. Intervals refine only against a literal and
        # Karr only on `==`; the octagon refines a *relational* inequality, which
        # is the guard shape Solidity is made of.
        dom = _shares_domain()
        o = dom.assume(dom.top(), Condition("userShares", "<=", "totalShares"))
        assert dom.bound_diff(o, "userShares", "totalShares") == 0

    def test_literal_guard_refines_both_components(self):
        dom = _shares_domain()
        o = dom.assume(dom.top(), Condition("fees", "<", 10))
        assert dom.upper(o, "fees") == 9
        o = dom.assume(o, Condition("fees", ">=", 2))
        assert dom.lower(o, "fees") == 2
        assert dom.bound_sum(o, "fees", "fees") == 18  # `2*fees <= 18`, coherent

    def test_the_engine_finds_the_refiner_and_kills_the_dead_edge(self):
        # End-to-end through `fixpoint_result`: the guard `fees > 100` on one
        # edge and the state `fees <= 10` on the other make that branch
        # unreachable, which the engine can only see because the octagon
        # satisfies the Refinable protocol.
        dom = _shares_domain()
        entry = dom.assume(dom.top(), Condition("fees", "<=", 10))
        cfg = CFG(
            "start", {"start": ("live", "dead")},
            {("start", "dead"): Condition("fees", ">", 100)},
        )
        result = fixpoint_result(cfg, dom, lambda _n, s: s, entry)
        assert result.dead_edges == (("start", "dead"),)

    def test_an_uninterpretable_guard_leaves_the_state_alone(self):
        dom = _shares_domain()
        top = dom.top()
        assert dom.assume(top, Condition("fees", "!=", 3)) == top
        assert dom.assume(top, Condition("fees", "<=", "fees")) == top


class TestOctagonIsPackedOnly:
    def test_construction_over_a_whole_contract_is_refused(self):
        # DBM closure is O(n^3) and doubling makes it O((2n)^3), so a
        # whole-contract instantiation is not a slow path, it is an infeasible
        # one. The cap is enforced at construction so there is nothing to fall
        # into by accident. (#3351)
        with pytest.raises(ValueError, match="variable-packed"):
            OctagonDomain([f"slot{i}" for i in range(MAX_PACK_VARIABLES + 1)])
        assert OctagonDomain(
            [f"slot{i}" for i in range(MAX_PACK_VARIABLES)]).variables

    def test_duplicate_names_collapse_rather_than_aliasing_a_row(self):
        dom = OctagonDomain(["a", "a", "b"])
        assert dom.variables == ("a", "b")

    def test_signing_is_injective_so_no_two_slots_share_a_row(self):
        # `+x` can never equal `-y`, and `+x == +y` only when the names were
        # already equal — which the duplicate collapse above already handled. So
        # even a slot spelled with a sign gets its own pair of rows.
        dom = OctagonDomain(["a", "+a"])
        o = dom.assume_upper(dom.top(), "a", 5)
        assert dom.upper(o, "a") == 5 and dom.upper(o, "+a") == inf

    def test_pack_takes_the_value_ledgers_first(self):
        custody = {"ledgers": [
            {"name": "nonce", "classification": "counter-or-config"},
            {"name": "userShares", "classification": "value-ledger"},
            {"name": "fees", "classification": "value-ledger"},
        ]}
        pack = pack_from_custody(custody)
        assert pack.variables == ("userShares", "fees", "nonce")

    def test_an_unwritten_ledger_is_dropped_with_its_reason(self):
        custody = {"ledgers": [
            {"name": "userShares", "classification": "value-ledger"},
            {"name": "ghostLedger", "classification": "unwritten"},
        ]}
        pack = pack_from_custody(custody)
        assert pack.variables == ("userShares",)
        assert any("ghostLedger" in d and "never written" in d for d in pack.dropped)

    def test_a_slot_the_samples_never_carry_is_dropped_with_its_reason(self):
        custody = {"ledgers": [
            {"name": "userShares", "classification": "value-ledger"},
            {"name": "unlogged", "classification": "value-ledger"},
        ]}
        pack = pack_from_custody(custody, observed=["userShares"])
        assert pack.variables == ("userShares",)
        assert any("unlogged" in d and "no observed value" in d for d in pack.dropped)

    def test_the_cap_is_reported_never_silently_applied(self):
        custody = {"ledgers": [
            {"name": f"slot{i}", "classification": "value-ledger"}
            for i in range(MAX_PACK_VARIABLES + 3)
        ]}
        pack = pack_from_custody(custody)
        assert len(pack.variables) == MAX_PACK_VARIABLES
        assert len(pack.dropped) == 3
        assert all("pack cap" in d for d in pack.dropped)
        assert "not packed" in pack.notes

    def test_an_empty_pack_says_nothing_was_selected(self):
        pack = pack_from_custody(None)
        assert pack.variables == ()
        assert "nothing was selected" in pack.notes

    @pytest.mark.parametrize("limit", [-1, 0])
    def test_a_non_positive_limit_packs_nothing_rather_than_slicing_backwards(
            self, limit):
        # `min(limit, MAX)` clamped only the top, so a negative limit reached the
        # slices as a negative INDEX: the pack came back one slot short of
        # everything, described as "over the -1-slot pack cap". (#3351)
        custody = {"ledgers": [
            {"name": f"s{i}", "classification": "value-ledger"} for i in range(5)]}
        pack = pack_from_custody(custody, limit=limit)
        assert pack.variables == ()
        assert len(pack.dropped) == 5

    @pytest.mark.parametrize("malformed", [
        [{"name": "x"}], "text", 42, {"ledgers": {"a": 1}}, {"ledgers": None},
        {"ledgers": ["not-a-row", 7]},
    ])
    def test_a_malformed_custody_block_degrades_instead_of_raising(self, malformed):
        # `value-flow.json` is read from disk, so a `valueCustody` that is a list
        # rather than a mapping would otherwise take the whole p5 derivation down
        # with an AttributeError. A malformed artifact packs nothing. (#3351)
        assert pack_from_custody(malformed).variables == ()


class TestSumBoundSeeds:
    def test_a_bound_the_unary_ranges_already_give_is_not_a_seed(self):
        # `a <= 3 ∧ b <= 4` entails `a + b <= 7`, which intervals and zones both
        # hold. Re-emitting it would be noise dressed as a new relation; a seed
        # survives exactly when it is strictly tighter than upper(a) + upper(b),
        # which is exactly when zone provably cannot represent it. (#3351)
        dom = OctagonDomain(["a", "b"])
        loose = dom.assume_upper(dom.assume_upper(dom.top(), "a", 3), "b", 4)
        assert dom.bound_sum(loose, "a", "b") == 7
        assert [s["invariant"] for s in sum_bound_seeds(loose, dom)] == []

        tight = dom.assume_sum(loose, "a", "b", 5)
        assert "a + b <= 5" in [s["invariant"] for s in sum_bound_seeds(tight, dom)]

    def test_the_fixture_seeds_the_accounting_relation(self):
        dom = _shares_domain()
        seeds = sum_bound_seeds(dom.from_samples(_SOLVENT), dom)
        predicates = [s["invariant"] for s in seeds]
        assert "userShares + fees <= totalShares" in predicates
        assert "userShares + fees <= 85" in predicates

    def test_the_mutant_seeds_no_solvency_relation(self):
        dom = _shares_domain()
        seeds = sum_bound_seeds(dom.from_samples(_INSOLVENT), dom)
        assert "userShares + fees <= totalShares" not in [
            s["invariant"] for s in seeds]

    def test_no_derived_bound_is_false_of_a_token_scale_sample(self):
        # The scale Solidity actually runs at. float64 is exact only to 2**53,
        # which is below ONE 1e18-scaled token, so a rounded-down sample made
        # the derived sum bound strictly tighter than the state it came from:
        # `userShares + fees <= 70e18` emitted while an observed state summed to
        # `70e18 + 1`. A derived bound that is false of its own samples is a
        # false accounting invariant, so the DBM carries exact integers. (#3351)
        e = 10**18
        samples = [
            {"userShares": 60 * e + 1, "fees": 10 * e, "totalShares": 100 * e},
            {"userShares": 30 * e, "fees": 40 * e, "totalShares": 100 * e},
        ]
        dom = _shares_domain()
        state = dom.from_samples(samples)
        assert dom.bound_sum(state, "userShares", "fees") == 70 * e + 1
        for bound in derive_sum_bounds(state, dom):
            limit = bound.limit
            for sample in samples:
                lhs = sample[bound.a] + sample[bound.b]
                rhs = sample[limit] if isinstance(limit, str) else limit
                assert (lhs <= rhs if bound.op == "<=" else lhs >= rhs), (
                    f"{bound.predicate} is false of {sample}")

    def test_a_uint256_extreme_survives_the_matrix(self):
        top = 2**256 - 1
        dom = OctagonDomain(["a", "b"])
        state = dom.from_samples([{"a": top, "b": 0}, {"a": top - 1, "b": 1}])
        assert dom.bound_sum(state, "a", "b") == top
        assert dom.upper(state, "a") == top

    def test_a_sampled_seed_is_a_candidate_not_a_proof(self):
        # Same rule Karr's affine_seeds follows: a relation read off observed
        # states held on the states that were sampled, and must travel as a
        # candidate rather than as an established fact. (#3098)
        dom = _shares_domain()
        [seed, *_] = sum_bound_seeds(dom.from_samples(_SOLVENT), dom)
        assert seed["verified"] is False and seed["confidence"] == "low"
        assert seed["kind"] == "sum-bound" and seed["source"] == "octagon"


class TestSumBoundsReachHoudini:
    def test_houdini_now_represents_the_sum_shape(self):
        c = parse_candidate("userShares + fees <= totalShares")
        assert c is not None
        assert c.summands() == ("userShares", "fees") and c.right == "totalShares"
        assert c.variables() == ("userShares", "fees", "totalShares")

    def test_an_affine_equality_still_belongs_to_karr(self):
        # `a + b == k` is exactly decidable by Karr and only decidable by the
        # interval domain when both sides are pinned to a point. Letting this
        # parser claim it would swap an exact filter for a much weaker one.
        assert parse_candidate("userShares + fees == 100") is None

    def test_a_malformed_sum_is_withheld(self):
        assert parse_candidate("userShares + <= totalShares") is None
        assert parse_candidate("userShares + fees * 2 <= totalShares") is None

    def test_the_split_is_three_way_and_the_unknown_set_is_the_fuzz_queue(self):
        # The routing obligation: derived sum bounds go through the SAME
        # inductiveness filter zone and Karr candidates do, and the residue no
        # domain could decide is the p5 harness's queue. (#3093, #3351)
        run = mine_sum_bounds(
            _SOLVENT, _PACK, {"skim": ["totalShares"], "readOnly": []})
        assert run.status == "run" and run.bounds
        assert run.result.status == "run"
        assert {v.verdict for v in run.verdicts} <= {PROVEN, REFUTED, UNKNOWN}
        # Neither claim is written, so the sum bound over the two survives…
        assert "userShares + fees <= 85" in run.proven
        # …while the relation against the supply `skim` havocs does not.
        assert "userShares + fees <= totalShares" in run.fuzz_queue
        assert run.to_dict()["fuzzQueue"] == list(run.fuzz_queue)

    def test_a_proof_says_relative_to_the_sampled_envelope(self):
        # An octagon read off observed states is inductive relative to THOSE
        # states, not established from deployment, and the verdict has to say so
        # or a sampled envelope travels as a proof. (#3098)
        #
        # The preservation lane is where that wording lives. Since #3356 Houdini
        # runs an octagon lane of its own and proves the same bound from ⊤ — a
        # STRONGER statement, since it assumes no envelope at all — so the merged
        # verdict is Houdini's and the envelope wording is asserted where it is
        # actually made. Either way no seed leaves marked verified.
        run = mine_sum_bounds(_SOLVENT, _PACK, {"skim": ["totalShares"]})
        [preserved] = [v for v in run.preservation if v.verdict == PROVEN
                       and v.expression == "userShares + fees <= 85"]
        assert "relative to that envelope" in preserved.reason
        [proven] = [v for v in run.verdicts if v.verdict == PROVEN
                    and v.expression == "userShares + fees <= 85"]
        assert "inductive relative to" in proven.reason
        assert all(seed["verified"] is False for seed in run.seeds)

    def test_the_interval_lane_alone_cannot_prove_a_tight_sum_bound(self):
        # Houdini's interval domain is non-relational, and a bound survives
        # derivation exactly when it is tighter than upper(a) + upper(b) —
        # precisely the information a store of independent ranges does not hold.
        # Pinned to that lane the filter still cannot decide it, which is why the
        # octagon had to discharge its own (#3351)…
        seeds = [{"invariant": "userShares + fees <= 85"}]
        transitions = [havoc_transition("skim", ["totalShares"])]
        interval_only = filter_candidates(
            seeds, transitions, lanes=[IntervalLane()])
        assert interval_only.fuzz_queue == ("userShares + fees <= 85",)
        # …and why running the check in the octagon instead is the whole of
        # #3356: the same candidate, the same transition model, decided.
        relational = filter_candidates(seeds, transitions)
        assert [v.verdict for v in relational.verdicts] == [PROVEN]
        assert relational.verdicts[0].domain == "octagon"
        assert relational.domains == ("interval", "octagon")

    def test_a_sum_bound_a_transition_breaks_is_refuted(self):
        # A refutation can only come from Houdini: forgetting a cell is an
        # over-approximation and cannot witness a violation, while an abstract
        # post-image can.
        def _accrue(store):
            fees = store.get("fees", Interval(0, 0))
            return {**store, "fees": Interval(fees.lo + 500, fees.hi + 500)}

        run = mine_sum_bounds(
            _SOLVENT, _PACK, {"accrue": ["fees"]},
            transitions=[Transition("accrue", _accrue)])
        assert "userShares + fees <= 85" in run.refuted
        assert all(v.counterexample for v in run.result.refuted)

    def test_no_write_model_puts_the_whole_pool_in_the_fuzz_queue(self):
        # A filter that could not run must never read as a discharged pool: with
        # no transition abstraction every candidate is vacuously inductive, so
        # Houdini skips, the octagon declines, and the entire pool stays a fuzz
        # target. (#3093)
        run = mine_sum_bounds(_SOLVENT, _PACK)
        assert run.status == "run" and run.result.status == "skipped"
        assert not run.proven and not run.refuted
        assert len(run.fuzz_queue) == len(run.bounds)
        assert all("never checked" in v.reason for v in run.preservation)

    def test_an_empty_write_model_proves_nothing(self):
        # `{}` is a model in which nothing can change, under which every relation
        # is vacuously preserved. Reading that as a proof would be the loudest
        # possible false green.
        run = mine_sum_bounds(_SOLVENT, _PACK, {})
        assert not run.proven
        assert all("vacuously preserved" in v.reason for v in run.preservation)

    def test_a_one_shot_write_model_is_not_read_as_writing_nothing(self):
        # Both filters walk every write set, and each bound walks it again. A
        # caller who supplied a generator would have it exhausted after the
        # first read, after which every later bound saw a function that writes
        # NOTHING and came back proven — a silently empty havoc, which is the
        # false green this pass exists to avoid. (#3351)
        model = {"skim": (c for c in _PACK)}
        run = mine_sum_bounds(_SOLVENT, _PACK, model)
        assert not run.proven
        assert run.proven == mine_sum_bounds(_SOLVENT, _PACK, {"skim": _PACK}).proven

    def test_a_getter_spelled_write_set_still_havocs_the_cell(self):
        # `havoc_transition` normalises `totalShares()` to `totalShares`, but
        # `forget` degrades silently on a name it does not track — so an
        # un-normalised write set forgot NOTHING, left the state untouched, and
        # reported the relation preserved. A false green out of a spelling
        # difference, and one the Houdini lane would not have made. Both lanes
        # go through the same cell-identity rule now. (#3351)
        raw = mine_sum_bounds(_SOLVENT, _PACK, {"skim": ["totalShares"]})
        getter = mine_sum_bounds(_SOLVENT, _PACK, {"skim": ["totalShares()"]})
        assert getter.proven == raw.proven
        assert "userShares + fees <= totalShares" not in getter.proven

    def test_the_havoc_transitions_are_built_from_the_same_write_model(self):
        run = mine_sum_bounds(_SOLVENT, _PACK, {"skim": ["totalShares"]})
        assert run.result.transitions == 1
        assert run.result.status == "run"

    def test_a_one_slot_pack_is_skipped_with_a_reason(self):
        run = mine_sum_bounds(_SOLVENT, VariablePack(variables=("userShares",)))
        assert run.status == "skipped"
        assert "no pair to bound" in run.skippedReason
        assert "not run" in run.notes

    def test_no_samples_is_skipped_not_a_discharged_pool(self):
        run = mine_sum_bounds([], _PACK, {"f": ["fees"]})
        assert run.status == "skipped" and run.bounds == ()
        assert "false green" in run.skippedReason


class TestSumBoundsRenderToTheHarness:
    def test_a_sum_bound_binds_to_the_targets_getters(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_render import (
            render_predicate,
        )

        source = """
        contract Vault {
            uint256 public userShares;
            uint256 public fees;
            uint256 public totalShares;
        }
        """
        assert render_predicate(
            "userShares + fees <= totalShares",
            source_text=source, target_contract="Vault",
        ) == "target.userShares() + target.fees() <= target.totalShares()"

    def test_an_unbindable_summand_refuses_rather_than_emitting_garbage(self):
        from audit_core.phases.p5_dynamic_analysis.invariant_render import (
            render_predicate,
        )

        source = "contract Vault { uint256 public userShares; }"
        assert render_predicate(
            "userShares + fees <= 100",
            source_text=source, target_contract="Vault") == ""


class TestReachesTheP5Derivation:
    """The wiring half: the pack, the seeds and the cap all reach the artifact."""

    _SRC = """
    contract Vault {
        uint256 public totalShares;
        uint256 public userShares;
        uint256 public fees;
        function deposit(uint256 a) external { userShares += a; totalShares += a; }
        function withdraw(uint256 a) external { userShares -= a; totalShares -= a; }
        function accrue(uint256 f) external { fees += f; }
        function claim(uint256 f) external { fees -= f; }
    }
    """

    def _run(self, sources, samples, writes, custody_sources=None):
        from pathlib import Path

        from audit_core.phases.p1_fingerprinting.custody_structure import (
            extract_custody,
        )
        from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
            run_invariant_derivation,
        )
        custody = extract_custody(custody_sources or sources)
        return run_invariant_derivation(
            Path("."), sources, None, {"valueCustody": custody}, None,
            state_samples=samples, writes_by_function=writes)

    def test_the_sum_bounds_become_candidate_invariants(self):
        # The end-to-end claim: custody_structure picks the value ledgers, the
        # octagon packs them, and the accounting relation neither zone nor Karr
        # can hold arrives as a ranked candidate with its provenance. (#3351)
        result = self._run(
            [("src/Vault.sol", self._SRC)], _SOLVENT,
            {"deposit": ["userShares", "totalShares"], "accrue": ["fees"]})
        assert "octagon" in result.factSources
        derived = [i for i in result.candidateInvariants
                   if "octagon" in " ".join(i.preconditions)]
        assert "userShares + fees <= totalShares" in [i.description for i in derived]
        # A candidate, never an assertion: the interval filter cannot prove a
        # tight sum bound, so nothing here is machine-checkable.
        assert not any(i.machineCheckable for i in derived)

    def test_a_target_with_no_custody_structure_derives_nothing_and_still_runs(self):
        result = self._run([("src/Vault.sol", self._SRC)], _SOLVENT, {"f": ["x"]},
                           custody_sources=[("src/E.sol", "contract E {}")])
        assert "octagon" not in result.factSources
        assert result.status == "run"

    def test_a_pack_the_cap_truncated_says_so_in_the_artifact(self):
        # A cap nobody reports reads as "every value-bearing slot was related"
        # when it was not — the no-silent-caps rule. (#3351)
        n = MAX_PACK_VARIABLES + 3
        src = "contract W {\n" + "".join(
            f"  uint256 public s{i};\n"
            f"  function up{i}(uint256 a) external {{ s{i} += a; }}\n"
            f"  function dn{i}(uint256 a) external {{ s{i} -= a; }}\n"
            for i in range(n)) + "}"
        samples = [{f"s{i}": i * 10 + k for i in range(n)} for k in range(3)]
        result = self._run([("src/W.sol", src)], samples,
                           {f"up{i}": [f"s{i}"] for i in range(n)})
        assert "did not fit the pack" in result.notes
        assert f"{MAX_PACK_VARIABLES} of {n}" in result.notes

    def test_a_pack_that_fits_adds_no_coverage_caveat(self):
        result = self._run(
            [("src/Vault.sol", self._SRC)], _SOLVENT, {"accrue": ["fees"]})
        assert "did not fit the pack" not in result.notes

    def test_a_malformed_value_flow_does_not_take_the_derivation_down(self):
        from pathlib import Path

        from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
            run_invariant_derivation,
        )
        for broken in ({"valueCustody": ["oops"]}, {"valueCustody": "text"}, [], None):
            result = run_invariant_derivation(
                Path("."), [("src/Vault.sol", self._SRC)], None, broken, None,
                state_samples=_SOLVENT, writes_by_function={"accrue": ["fees"]})
            assert result.status in ("run", "no-target")


class TestOctagonRendering:
    def test_constraints_read_in_the_octagons_own_vocabulary(self):
        dom = OctagonDomain(["a", "b"])
        o = dom.assume_sum(dom.top(), "a", "b", 40)
        assert "a + b <= 40" in o.constraints()
        assert dom.top().constraints() == [] and str(dom.top()) == "⊤"
        assert dom.bottom().constraints() == ["false"]

    def test_a_point_state_renders_every_side(self):
        dom = OctagonDomain(["a", "b"])
        o = dom.of_sample({"a": 3, "b": 4})
        rendered = o.constraints()
        assert "a <= 3" in rendered and "a >= 3" in rendered
        assert "a + b <= 7" in rendered and "a + b >= 7" in rendered
        assert "a - b <= -1" in rendered

    def test_a_boolean_flag_is_not_a_quantity(self):
        dom = OctagonDomain(["a", "flag"])
        o = dom.of_sample({"a": 3, "flag": True})
        assert dom.upper(o, "flag") == inf and dom.lower(o, "flag") == -inf
