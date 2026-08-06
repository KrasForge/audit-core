"""Houdini's inductiveness check in a relational domain, not intervals (#3356)."""

from __future__ import annotations

from audit_core.logic.absint.houdini import (
    PROVEN,
    REFUTED,
    UNKNOWN,
    Effect,
    IntervalLane,
    Transition,
    apply_effects,
    assign,
    filter_candidates,
    forget,
    havoc_transition,
    houdini,
    parse_affine_candidate,
    parse_candidate,
    shift,
    update_transition,
)
from audit_core.logic.absint.interval import Interval, IntervalDomain
from audit_core.logic.absint.relational import (
    MAX_ZONE_VARIABLES,
    KarrLane,
    OctagonLane,
    ZoneLane,
    candidate_variables,
    select_lanes,
)

INTERVAL_ONLY = [IntervalLane()]


def _cands(*expressions: str):
    out = []
    for i, expression in enumerate(expressions):
        cand = (parse_candidate(expression, id=f"c{i + 1}")
                or parse_affine_candidate(expression, id=f"c{i + 1}"))
        assert cand is not None, expression
        out.append(cand)
    return out


def _verdict(result, expression):
    return next(v for v in result.verdicts if v.expression == expression)


class TestOrderingIsCertifiedByZone:
    def test_an_ordering_intervals_cannot_decide_is_proven_by_zone(self):
        # This is the whole issue. `userShares <= totalShares` is preserved
        # BECAUSE of the ordering, and an interval post-image sees two
        # independent ranges that overlap — so it landed unknown and went to the
        # fuzz lane, which is exactly the candidate most worth discharging
        # statically. A zone holds `userShares - totalShares <= 0` directly.
        pool = _cands("userShares <= totalShares")
        transitions = [havoc_transition("skim", ["idle"])]

        interval = houdini(pool, transitions, lanes=INTERVAL_ONLY)
        assert [v.verdict for v in interval.verdicts] == [UNKNOWN]

        relational = houdini(pool, transitions)
        assert [v.verdict for v in relational.verdicts] == [PROVEN]
        assert relational.verdicts[0].domain == "zone"

    def test_a_mutant_that_breaks_the_ordering_is_refuted_with_a_counterexample(self):
        # The other half of the contract: a relational domain that can prove an
        # ordering must also be able to REFUTE one, and must hand back the state
        # that escaped. The mutant rebuilds the ledger one short of the claim on
        # it, which no store of independent ranges can see — both cells stay in
        # range, and only their DIFFERENCE moved.
        pool = _cands("withdrawn <= deposited")
        mutant = update_transition(
            "settle", [assign("deposited", "withdrawn", -1)])

        interval = houdini(pool, [mutant], lanes=INTERVAL_ONLY)
        assert [v.verdict for v in interval.verdicts] == [UNKNOWN]

        result = houdini(pool, [mutant])
        broken = _verdict(result, "withdrawn <= deposited")
        assert broken.verdict == REFUTED
        assert broken.transition == "settle"
        assert broken.domain == "zone"
        assert set(broken.counterexample) == {"withdrawn", "deposited"}
        assert broken.counterexample["deposited"].startswith("[-1,")
        # An over-approximation cannot witness a concrete state, so the verdict
        # still has to read as a p6 lead rather than a finding.
        assert "confirm" in broken.reason

    def test_the_greatest_inductive_subset_still_needs_the_others(self):
        # A candidate inductive only in the presence of the others must survive,
        # which is the property the mutual fixpoint exists for — and it has to
        # keep holding once the check moved into a relational domain. `a <= t`
        # survives `a := b` only because `b <= t` is in the pool with it.
        roll = update_transition("roll", [assign("a", "b")])
        alone = houdini(_cands("a <= t"), [roll])
        assert [v.verdict for v in alone.verdicts] == [UNKNOWN]

        together = houdini(_cands("a <= t", "b <= t"), [roll])
        assert {v.verdict for v in together.verdicts} == {PROVEN}
        assert {v.domain for v in together.verdicts} == {"zone"}

    def test_a_non_relational_candidate_resolves_exactly_as_before(self):
        # No regression: a candidate the interval domain always decided must
        # reach the same verdict with the relational lanes present, or #3356
        # bought precision by moving the answers around.
        pool = _cands("cap == 5", "totalAssets <= 100")
        transitions = [havoc_transition("deposit", ["totalAssets()"])]
        interval = houdini(pool, transitions, lanes=INTERVAL_ONLY)
        relational = houdini(pool, transitions)
        assert ([v.verdict for v in interval.verdicts]
                == [v.verdict for v in relational.verdicts]
                == [PROVEN, UNKNOWN])


class TestConservationIsCertifiedByKarr:
    def test_an_affine_equality_is_parsed_and_proven(self):
        # `totalSupply == balanceA + balanceB` is the conservation shape a
        # phantom-balance bug breaks, and the comparison grammar rejects it
        # outright — it puts a sum under `==`. It used to land unknown for want
        # of a PARSER rather than for want of a domain that could decide it.
        pool = _cands("totalSupply == balanceA + balanceB")
        move = update_transition(
            "transfer", [shift("balanceA", -7), shift("balanceB", 7)])
        interval = houdini(pool, [move], lanes=INTERVAL_ONLY)
        assert [v.verdict for v in interval.verdicts] == [UNKNOWN]

        result = houdini(pool, [move])
        assert [v.verdict for v in result.verdicts] == [PROVEN]
        assert result.verdicts[0].domain == "karr"

    def test_a_write_that_breaks_conservation_is_refuted_with_the_pinned_value(self):
        # Karr can refute as well as confirm since #3356: `entails` only answers
        # "is this exact equality proven?", so a post-image that pins the sum to
        # 0 when the candidate says 100 came back merely "not proven". Reading the
        # pinned value out instead turns that into a refutation carrying the
        # value that contradicts it, which is what a p6 lead needs.
        # `c` and `d` are deliberately unpinned: the post-image fixes their SUM
        # and neither value, which is precisely the state an interval store
        # cannot read and an affine subspace can.
        pool = _cands("a + b == 100", "c + d == 90")
        mirror = update_transition("mirror", [assign("a", "c"), assign("b", "d")])

        interval = houdini(pool, [mirror], lanes=INTERVAL_ONLY)
        assert _verdict(interval, "a + b == 100").verdict == UNKNOWN

        broken = _verdict(houdini(pool, [mirror]), "a + b == 100")
        assert broken.verdict == REFUTED
        assert broken.domain == "karr"
        assert broken.counterexample["a + b"] == "90"

    def test_a_rational_coefficient_is_refused_rather_than_rounded(self):
        # Rounding `a == b / 2` into an integer relation would make the domain
        # decide a relation the auditor never wrote.
        assert parse_affine_candidate("totalIdle == totalAssets / 2") is None
        assert parse_affine_candidate("a == a") is None
        assert parse_affine_candidate("reserve0 * reserve1 == kLast") is None

    def test_a_getter_call_is_the_same_cell_in_the_affine_reading(self):
        cand = parse_affine_candidate("totalSupply() == balanceA() + balanceB()")
        assert cand is not None
        assert cand.variables() == ("balanceA", "balanceB", "totalSupply")
        assert dict(cand.terms) == {"totalSupply": 1, "balanceA": -1, "balanceB": -1}


class TestSumBoundsAreCertifiedByTheOctagon:
    def test_a_sum_bound_survives_a_write_to_neither_summand(self):
        pool = _cands("borrowed + reserved <= 100")
        result = houdini(pool, [havoc_transition("poke", ["unrelated"])])
        assert [v.verdict for v in result.verdicts] == [PROVEN]
        assert result.verdicts[0].domain == "octagon"

    def test_a_shift_that_breaks_the_sum_bound_is_not_proven(self):
        pool = _cands("borrowed + reserved <= 100")
        accrue = update_transition("accrue", [shift("borrowed", 500)])
        result = houdini(pool, [accrue])
        assert [v.verdict for v in result.verdicts] == [REFUTED]


class TestLaneSelection:
    def test_shape_picks_the_domain(self):
        assert [lane.name for lane in select_lanes(_cands("a <= b"))] == ["zone"]
        assert [lane.name for lane in select_lanes(_cands("a + b <= 5"))] == ["octagon"]
        assert [lane.name for lane in select_lanes(_cands("a == b"))] == ["zone", "karr"]
        assert [lane.name for lane in select_lanes(_cands("a + b == 5"))] == ["karr"]

    def test_a_pool_of_constant_bounds_needs_no_relational_lane(self):
        # A zone over a pool of constant bounds proves nothing an interval store
        # did not already have, and its closure is not free.
        assert select_lanes(_cands("a <= 5", "b >= 1")) == []

    def test_a_pool_too_wide_to_relate_falls_back_rather_than_truncating(self):
        # The cap is a refusal, not a silent truncation: a pack of an arbitrary
        # subset would report a partial result as if it covered the pool.
        wide = _cands(*[f"v{i} <= v{i + 1}" for i in range(MAX_ZONE_VARIABLES + 2)])
        assert len(candidate_variables(wide)) > MAX_ZONE_VARIABLES
        assert select_lanes(wide) == []
        # …and the filter still runs, in the lane that has no cap.
        result = houdini(wide, [havoc_transition("poke", ["nothing"])])
        assert result.domains == ("interval",)
        assert result.status == "run"

    def test_the_default_lane_set_always_contains_the_fallback(self):
        result = houdini(_cands("a <= b"), [havoc_transition("poke", ["x"])])
        assert result.domains[0] == "interval"
        assert result.to_dict()["domains"] == list(result.domains)


class TestLanesWithholdRatherThanGuess:
    def test_a_transition_with_no_effect_model_leaves_a_lane_at_top(self):
        # An opaque post callable is unreadable by a relational domain. ⊤ is the
        # sound answer and it decides nothing; guessing at the update would let
        # the lane prove a candidate the transition breaks. The same transition
        # written as effects IS readable and the ordering comes out proven, which
        # is the whole difference the effect model buys.
        opaque = Transition("mystery", lambda store: dict(store))
        result = houdini(_cands("a <= b"), [opaque])
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]
        # The interval lane DID evaluate it, so this is not a degraded run.
        assert result.degraded == ()

        modelled = houdini(_cands("a <= b"), [havoc_transition("mystery", [])])
        assert [v.verdict for v in modelled.verdicts] == [PROVEN]

    def test_only_a_transition_no_lane_could_evaluate_is_degraded(self):
        def _boom(store):
            raise RuntimeError("no transition relation for this function")

        result = houdini(_cands("a <= b"), [Transition("mint", _boom)])
        assert result.degraded == ("mint",)
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]

    def test_a_bottom_relational_state_is_undecided_not_proven(self):
        # Every relation holds vacuously of an unreachable state, so one
        # degenerate abstraction must not discharge the pool. Empty is not clean.
        lane = ZoneLane(("a", "b"))
        assert lane.check(lane.zones.bottom(), _cands("a <= b")[0]) == "undecided"
        karr = KarrLane(("a", "b"))
        assert karr.check(karr.affine.bottom(), _cands("a == b")[0]) == "undecided"
        octagon = OctagonLane(("a", "b"))
        assert octagon.check(octagon.octagons.bottom(),
                             _cands("a + b <= 5")[0]) == "undecided"

    def test_a_negative_initial_bound_is_not_overwritten_by_the_universe(self):
        # An unnamed cell is `IntervalDomain.top()` = [0, max], so `v >= 0` is the
        # universe already in force. A NAMED cell is whatever the store says, and
        # layering the universe over it would drop every state below zero for a
        # cell bounded at [-5, 5] — dropping reachable states is how a domain
        # comes to manufacture proofs. `invariant_synth` mines `v <= 0`, so a
        # negative sampled cell is not hypothetical.
        lane = ZoneLane(("a", "b"))
        state = lane.initial({"a": Interval(-5, -1), "b": Interval(0, 10)})
        assert lane.zones.lower(state, "a") == -5
        assert lane.zones.upper(state, "a") == -1
        # …and the ordering that follows from those bounds is `a <= b`, not the
        # `a >= 0` a blanket universe would have asserted.
        assert lane.check(state, _cands("a <= b")[0]) == "holds"
        assert lane.check(state, _cands("a >= 0")[0]) == "violated"

    def test_a_shape_no_domain_expresses_is_unknown_never_proven(self):
        result = filter_candidates(
            [{"expression": "reserve0() * reserve1() >= kLast()"}],
            [havoc_transition("swap", ["reserve0"])])
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]
        assert "interval domain" in result.verdicts[0].reason

    def test_a_three_summand_relation_is_outside_the_octagon(self):
        lane = OctagonLane(("a", "b", "c", "t"))
        assert lane.expresses(_cands("a + b <= t")[0]) is True
        assert lane.expresses(_cands("a + b + c <= t")[0]) is False


class TestTheEffectModel:
    def test_a_havoc_carries_its_write_set_as_effects(self):
        t = havoc_transition("deposit", ["totalAssets()", "totalAssets"])
        # Normalised and deduplicated, so the relational lane forgets exactly the
        # cell the interval store drops.
        assert t.effects == (Effect("forget", "totalAssets"),)

    def test_both_halves_of_an_update_transition_come_from_one_description(self):
        t = update_transition("bump", [shift("a", 5), assign("b", "a"), forget("c")])
        dom = IntervalDomain()
        store = {"a": Interval(1, 2), "b": Interval(9, 9), "c": Interval(3, 3)}
        assert t.post(store) == apply_effects(store, t.effects, dom)
        assert t.post(store) == {"a": Interval(6, 7), "b": Interval(6, 7)}

    def test_an_assignment_from_an_unknown_cell_makes_the_target_top(self):
        dom = IntervalDomain()
        out = apply_effects({"b": Interval(1, 1)}, (assign("b", "missing"),), dom)
        assert "b" not in out
