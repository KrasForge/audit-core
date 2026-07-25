"""Relational-domain state-invariant synthesizer (#2104)."""

from __future__ import annotations

import json

from audit_core.logic.absint.houdini import Transition
from audit_core.logic.absint.interval import Interval
from audit_core.logic.absint.invariant_synth import (
    bounds,
    conservation,
    differences,
    discharged_seeds,
    mine,
    monotonic,
    orderings,
    samples_from_decoded_logs,
    samples_from_forge_json,
    synthesize,
    synthesized_seeds,
)


class TestConservation:
    def test_constant_sum(self):
        # totalAssets + fees == 100 across all states.
        samples = [
            {"totalAssets": 100, "fees": 0},
            {"totalAssets": 70, "fees": 30},
            {"totalAssets": 40, "fees": 60},
        ]
        invs = conservation(samples)
        # Vars are emitted in sorted order.
        assert any(i.predicate == "fees + totalAssets == 100" for i in invs)

    def test_no_conservation_when_sum_varies(self):
        samples = [{"a": 1, "b": 1}, {"a": 2, "b": 3}]
        assert conservation(samples) == []


class TestOrderings:
    def test_le_ordering(self):
        samples = [{"debt": 1, "collateral": 10}, {"debt": 5, "collateral": 8}]
        assert any(i.predicate == "debt <= collateral" for i in orderings(samples))

    def test_equality(self):
        samples = [{"a": 3, "b": 3}, {"a": 7, "b": 7}]
        assert any(i.predicate == "a == b" and i.kind == "equality" for i in orderings(samples))


class TestBounds:
    def test_non_negative(self):
        samples = [{"x": 0}, {"x": 5}, {"x": 100}]
        assert any(i.predicate == "x >= 0" for i in bounds(samples))

    def test_constant(self):
        # Two *distinct* states in which `cap` never moved. Rewritten from
        # `[{"cap": 1000}, {"cap": 1000}]`: one state recorded twice is one
        # observation, and "cap == 1000" mined from it is the under-sampling
        # artifact the miner now withholds. (#3083)
        samples = [{"cap": 1000, "supply": 1}, {"cap": 1000, "supply": 7}]
        assert any(i.predicate == "cap == 1000" for i in bounds(samples))


class TestMonotonic:
    def test_non_decreasing(self):
        trace = [{"nonce": 0}, {"nonce": 1}, {"nonce": 3}]
        assert any("nonce is non-decreasing" in i.predicate for i in monotonic(trace))

    def test_not_monotonic(self):
        trace = [{"x": 5}, {"x": 3}]
        assert monotonic(trace) == []


class TestSynthesize:
    def test_combines_families(self):
        samples = [
            {"assets": 100, "liabilities": 0},
            {"assets": 40, "liabilities": 60},
        ]
        invs = synthesize(samples)
        preds = {i.predicate for i in invs}
        assert "assets + liabilities == 100" in preds

    def test_seeds_shape(self):
        # Two distinct states — with the single sample this used to pass, mining
        # is withheld and `all([])` would assert nothing at all. (#3083)
        seeds = synthesized_seeds([{"a": 1, "b": 1}, {"a": 2, "b": 2}])
        assert seeds and all(s["source"] == "invariant-synthesis" for s in seeds)

    def test_ordered_adds_monotonic(self):
        trace = [{"supply": 0}, {"supply": 10}]
        invs = synthesize(trace, ordered=True)
        assert any(i.kind == "monotonic" for i in invs)


# ── absint K1: the sign bound comes from the F1 sign domain (#3079) ──────


class TestSignBounds:
    def test_non_positive_bound_is_emitted(self):
        # A variable negative in every sample yielded NO bound at all — only the
        # `>= 0` side was mined — so a synthesized-invariant queue read as "nothing
        # holds for this variable" when `v <= 0` provably does. (#3079)
        samples = [{"pnl": -5}, {"pnl": -1}, {"pnl": -100}]
        assert any(i.predicate == "pnl <= 0" and i.kind == "bound"
                   for i in bounds(samples))

    def test_mixed_sign_variable_gets_no_bound(self):
        # A variable that straddles zero is not bounded either way — the sign
        # domain must not be widened into a false "safe" claim. (#3079)
        assert bounds([{"delta": -1}, {"delta": 1}]) == []

    def test_non_negative_bound_unchanged(self):
        # The pre-existing non-negativity result is preserved by the sign-domain
        # rewrite (zero ⊔ pos is still a `>= 0` bound). (#3079)
        assert any(i.predicate == "x >= 0" for i in bounds([{"x": 0}, {"x": 5}]))


# ── absint K11: orderings come from the zone / DBM domain (#3099) ────────


class TestDifferences:
    def test_constant_gap_between_two_accounts_is_synthesized(self):
        # `totalShares - userShares == 40` is the exact accounting relation, and
        # no pass could state it: their sum moves (so `conservation` sees
        # nothing) and the ordering pass, which only tests the coefficient-free
        # `a <= b`, could say no more than "userShares stays below totalShares".
        # The zone bounds the difference from both sides, so it comes out. (#3099)
        samples = [
            {"totalShares": 100, "userShares": 60},
            {"totalShares": 140, "userShares": 100},
        ]
        assert conservation(samples) == []
        preds = {i.predicate for i in synthesize(samples)}
        assert "totalShares - userShares == 40" in preds
        assert "userShares <= totalShares" in preds

    def test_a_gap_that_moves_yields_nothing(self):
        # A difference that is not constant across the samples establishes no
        # relation — emitting the loosest observed gap would be a guess, and a
        # false invariant costs the auditor as much as a missed one. (#3099)
        assert differences([{"a": 10, "b": 1}, {"a": 20, "b": 5}]) == []

    def test_undersampled_states_withhold_the_difference(self):
        # Every difference is constant across a single observed state, so
        # `a - b == 4` there is an artifact of the sample set rather than a
        # relation — and a state recorded twice is still one observation. (#3099)
        assert differences([{"a": 5, "b": 1}]) == []
        assert differences([{"a": 5, "b": 1}, {"a": 5, "b": 1}]) == []

    def test_equal_pair_is_an_equality_not_a_zero_difference(self):
        # A zero gap is the equality the ordering pass already emits; restating
        # it as `a - b == 0` would duplicate the same fact in two families. (#3099)
        samples = [{"a": 3, "b": 3}, {"a": 7, "b": 7}]
        assert differences(samples) == []
        assert any(i.kind == "equality" for i in orderings(samples))


class TestOrderingsFromTheZone:
    def test_relations_are_unchanged_by_the_zone_rewrite(self):
        # Reading `a - b <= 0` off the closed DBM must decide exactly what the
        # pairwise sample scan decided — the domain replaces the ad-hoc test, it
        # does not widen it. (#3099)
        samples = [
            {"debt": 1, "collateral": 10, "fee": 1},
            {"debt": 5, "collateral": 8, "fee": 5},
        ]
        assert {(i.kind, i.predicate) for i in orderings(samples)} == {
            ("ordering", "debt <= collateral"),
            ("ordering", "fee <= collateral"),
            ("equality", "debt == fee"),
        }

    def test_a_pair_that_crosses_is_not_ordered(self):
        # The values cross between the two states, so neither direction holds and
        # the pass must stay silent about the pair. (#3099)
        assert orderings([{"a": 1, "b": 2}, {"a": 3, "b": 2}]) == []

    def test_no_samples_establishes_nothing(self):
        # "empty ≠ clean": with no sampled state the zone is ⊥, in which every
        # difference bound vacuously holds — reading relations off it would emit
        # an ordering for every pair of variables. (#3099)
        assert orderings([]) == []
        assert synthesize([]) == []


# ── absint K3: dynamic mining, not abstract interpretation (#3083) ───────


class TestUnderSampledMiningIsWithheld:
    def test_a_single_observed_state_mines_nothing(self):
        # Over one state every pair sums to a constant, every variable equals its
        # own value and every pair is ordered, so the miner emitted a full set of
        # "invariants" that only describe how little was sampled. Seeded into p5
        # those become harness assertions that pass for the wrong reason. (#3083)
        result = mine([{"totalAssets": 100, "fees": 0}])
        assert result.invariants == ()
        assert result.status == "skipped"
        assert synthesize([{"totalAssets": 100, "fees": 0}]) == []

    def test_one_state_recorded_twice_is_still_one_observation(self):
        # Gating on the sample *count* would let a fuzz run that logged the same
        # state on every step clear the bar and mine the same artifacts. (#3083)
        state = {"cap": 1000, "supply": 5}
        result = mine([dict(state), dict(state), dict(state)])
        assert result.status == "skipped" and result.distinctStates == 1
        assert result.samples == 3

    def test_withheld_mining_does_not_read_as_a_clean_run(self):
        # "empty ≠ clean": a run that was never performed must be distinguishable
        # from one that mined nothing, or an under-sampled trace reads like a
        # target with no relations to check. (#3083)
        withheld = mine([{"x": 1}])
        found_nothing = mine([{"delta": -1}, {"delta": 1}])
        assert withheld.invariants == found_nothing.invariants == ()
        assert (withheld.status, found_nothing.status) == ("skipped", "mined")
        assert "distinct observed states" in withheld.skippedReason
        assert "not run" in withheld.notes and "not run" not in found_nothing.notes
        assert withheld.to_dict()["skippedReason"] == withheld.skippedReason


class TestSeedsAreCandidatesNotProofs:
    def test_seed_is_tagged_unverified(self):
        # The module claimed "a sound over-approximation ... not a guess", so a
        # mined predicate was indistinguishable from a model-checked one
        # (`verified: True`) once both were seed dicts — and a consumer that
        # cannot tell them apart asserts the guess. (#3083)
        seeds = synthesized_seeds([{"a": 1, "b": 2}, {"a": 3, "b": 9}])
        assert seeds
        assert all(s["verified"] is False and s["confidence"] == "low"
                   for s in seeds)

    def test_notes_state_the_guarantee_the_samples_support(self):
        # The mined pool travels with what it actually means: held on the observed
        # states, discharge before asserting. (#3083)
        notes = mine([{"a": 1, "b": 2}, {"a": 3, "b": 9}]).notes
        assert "observed" in notes and "discharge" in notes


class TestSampleProducer:
    def test_decoded_logs_become_state_samples(self):
        # The `samples` parameter had no supplier anywhere in the pipeline, so a
        # capable miner was inert on a real target — a fuzz lane's logged state
        # dumps are the states it was always meant to read. (#3083)
        logs = [
            "  totalAssets: 100",
            "  fees: 0",
            "  Error: assertion failed",     # not a state cell — skipped, not guessed
            "  totalAssets: 0x28",
            "  fees: 60",
        ]
        assert samples_from_decoded_logs(logs) == [
            {"totalAssets": 100, "fees": 0},
            {"totalAssets": 40, "fees": 60},
        ]

    def test_produced_samples_feed_the_miner(self):
        # End to end: a forge invariant run's decoded logs mine the conservation
        # relation, which is the plumbing the module lacked entirely. (#3083)
        raw = json.dumps({
            "test/Vault.t.sol:VaultInvariants": {
                "test_results": {
                    "invariant_solvency()": {
                        "status": "Success",
                        "decoded_logs": ["totalAssets: 100", "fees: 0",
                                         "totalAssets: 40", "fees: 60"],
                    },
                },
            },
        })
        samples = samples_from_forge_json(raw)
        assert len(samples) == 2
        assert any(i.predicate == "fees + totalAssets == 100"
                   for i in mine(samples).invariants)

    def test_unparseable_runner_output_degrades(self):
        # A truncated or non-JSON runner log must yield no samples (the miner then
        # reports a skipped run) rather than raising into the p5 lane. (#3083)
        assert samples_from_forge_json("no tests to run") == []
        assert samples_from_forge_json("") == []
        assert samples_from_forge_json('{"suite": {"test_results": null}}') == []
        assert samples_from_forge_json('["not a suite map"]') == []


def _drain(store):
    """``v' = -1`` — a transition that puts a mined `v >= 0` out of range."""
    return {"v": Interval(-10, -1)}


class TestDischargeGate:
    def test_refuted_candidate_never_reaches_a_harness(self):
        # Mined candidates went straight to `derive_invariants` / p5 as fuzz
        # targets; one the transition semantics contradict became a harness
        # assertion that fails for the wrong reason. Houdini drops it first. (#3083)
        mined = mine([{"v": 1, "w": 2}, {"v": 3, "w": 9}])
        assert any(i.predicate == "v >= 0" for i in mined.invariants)
        kept = discharged_seeds(mined, [Transition("drain", _drain)])
        assert "v >= 0" not in {s["invariant"] for s in kept}
        assert {s["dischargeVerdict"] for s in kept} <= {"proven", "unknown"}

    def test_a_filter_that_could_not_run_is_not_a_discharged_pool(self):
        # With no transition abstraction every candidate is vacuously inductive;
        # marking the pool proven there would be the loudest possible false green,
        # so each survivor comes back `unknown` — the fuzz queue. (#3083)
        mined = mine([{"v": 1, "w": 2}, {"v": 3, "w": 9}])
        kept = discharged_seeds(mined, [])
        assert len(kept) == len(mined.invariants)
        assert {s["dischargeVerdict"] for s in kept} == {"unknown"}
        assert all(s["verified"] is False for s in kept)
