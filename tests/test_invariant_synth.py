"""Dynamic invariant mining over observed states (#2104, #3083).

Titled "relational-domain state-invariant synthesizer" until #3083 established
that the module is Daikon-style dynamic mining and not an abstract domain. The
distinction is the whole point of these tests: nothing here is proven, so every
guard against mining an artifact of the sample set is load-bearing.
"""

from __future__ import annotations

import json

from audit_core.logic.absint.houdini import Transition
from audit_core.logic.absint.interval import Interval
from audit_core.logic.absint.invariant_synth import (
    CallTransition,
    affine_relations,
    bounds,
    call_transitions,
    call_transitions_from_states,
    categorical,
    conservation,
    default_derivation,
    derivation_from_custody,
    derive_samples,
    differences,
    discharged_seeds,
    implications,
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
        # `userShares <= totalShares` used to be asserted here alongside it, and
        # is now suppressed on purpose: the exact gap entails the ordering, so
        # emitting both put the same fact in the pool twice and Houdini could
        # not thin it (a redundant invariant is perfectly inductive). The
        # ordering is still *true*, it is just implied by a strictly stronger
        # retained form, which is the rule #3388 asks for. The zone pass itself
        # is unchanged — `orderings()` still reports it.
        assert "userShares <= totalShares" not in preds
        assert any(i.predicate == "userShares <= totalShares" for i in orderings(samples))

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


# ── absint: derived variables for the miner (#3384) ──────────────────────


#: Three states of a token whose ledger is a mapping. `totalSupply` moves, so no
#: bound pins it; the supply law only becomes *statable* once the ledger's total
#: is a column.
_CUSTODY_SAMPLES = [
    {"totalSupply": 100, "balances": {"alice": 60, "bob": 40},
     "balanceOf(this)": 100},
    {"totalSupply": 150, "balances": {"alice": 60, "bob": 90},
     "balanceOf(this)": 160},
    {"totalSupply": 150, "balances": {"alice": 20, "bob": 130},
     "balanceOf(this)": 200},
]

_CUSTODY_BLOCK = {"ledgers": [
    {"name": "balances", "classification": "value-ledger"},
    {"name": "lastNonce", "classification": "unwritten"},
]}


class TestDerivedVariables:
    def test_supply_law_over_a_mapping_ledger_is_mineable_at_all(self):
        # `totalSupply == sum(balances)` is the phantom-balance / inflation
        # family, and it was unmineable at ANY sample count: `_numeric_vars`
        # kept only top-level numeric cells, so the term `sum(balances)` never
        # appeared in a sample and no template could relate it. (#3384)
        raw = mine(_CUSTODY_SAMPLES, derive=False)
        assert not any("balances" in i.predicate for i in raw.invariants)

        result = mine(_CUSTODY_SAMPLES, custody=_CUSTODY_BLOCK)
        preds = {i.predicate for i in result.invariants}
        assert "sum(balances) == totalSupply" in preds
        assert result.derived == ("count(balances)", "sum(balances)")

    def test_a_mint_that_skips_the_ledger_breaks_the_law(self):
        # The mutant: the last state mints supply without crediting a holder.
        # The relation must NOT be mined, or the miner would hand a harness an
        # assertion that passes on the buggy contract. (#3384)
        mutant = [*_CUSTODY_SAMPLES[:2],
                  {"totalSupply": 170, "balances": {"alice": 20, "bob": 130},
                   "balanceOf(this)": 200}]
        preds = {i.predicate for i in mine(mutant, custody=_CUSTODY_BLOCK).invariants}
        assert "sum(balances) == totalSupply" not in preds

    def test_solvency_needs_the_contract_balance_column(self):
        # `sum(balances) <= balanceOf(this)` is the solvency relation. The miner
        # cannot call a chain, so the balance must arrive in the sample — and it
        # could not: the log-cell pattern was identifier-only, so a harness
        # logging `balanceOf(this)` had the whole line dropped. (#3384)
        preds = {i.predicate for i in mine(_CUSTODY_SAMPLES,
                                          custody=_CUSTODY_BLOCK).invariants}
        assert "sum(balances) <= balanceOf(this)" in preds
        assert samples_from_decoded_logs(["balanceOf(this): 100", "totalSupply: 100"]) == [
            {"balanceOf(this)": 100, "totalSupply": 100}]

    def test_the_derived_set_is_targeted_by_custody_not_a_cross_product(self):
        # Driven by `custody_structure` (#3323): a ledger nothing writes carries
        # no relation and is not aggregated, and the reason is recorded rather
        # than leaving a reader to guess why it has no `sum()` column. (#3384)
        spec = derivation_from_custody(_CUSTODY_BLOCK, _CUSTODY_SAMPLES)
        assert spec.columns == ("sum(balances)", "count(balances)")
        assert any("lastNonce" in note for note in spec.dropped)

    def test_the_derived_set_is_bounded(self):
        # Sample width is the whole reason the plan is a plan. Ten collection
        # cells would be twenty columns; the cap makes "bounded" a guarantee.
        wide = [{f"m{i}": {"k": i + n} for i in range(10)} for n in range(3)]
        spec = default_derivation(wide, limit=4)
        assert len(spec.columns) == 4
        assert sum("over the 4 derived term cap" in note for note in spec.dropped) == 8

    def test_a_clock_difference_makes_staleness_mineable(self):
        # `block.timestamp - lastUpdate` is a simple binary derivation, and
        # without it a staleness bound has no term to be a bound ON. (#3384)
        samples = [
            {"block.timestamp": 1000, "lastUpdate": 900},
            {"block.timestamp": 1200, "lastUpdate": 1150},
            {"block.timestamp": 1500, "lastUpdate": 1490},
        ]
        result = mine(samples)
        assert "block.timestamp - lastUpdate" in result.derived
        assert any(i.predicate == "block.timestamp - lastUpdate >= 0"
                   for i in result.invariants)

    def test_a_malformed_custody_block_degrades_to_the_default_plan(self):
        # `value-flow.json` is read from disk. A `valueCustody` that is a list
        # must not take the miner down, and must not silently mine nothing
        # either: "p1 never ran" is not "this target has no ledgers". (#3384)
        spec = derivation_from_custody(["not a block"], _CUSTODY_SAMPLES)
        assert spec.columns == ("sum(balances)", "count(balances)")
        assert any("no custody ledger matched" in note for note in spec.dropped)

    def test_the_distinct_state_guard_applies_to_the_widened_set(self):
        # One observed state stays one observed state however many columns are
        # derived from it — the guard must not be bought off with width. (#3384)
        result = mine([_CUSTODY_SAMPLES[0]], custody=_CUSTODY_BLOCK)
        assert result.status == "skipped" and result.invariants == ()

    def test_a_non_numeric_entry_withholds_the_sum_not_the_count(self):
        # A ledger row holding a string is malformed; adding it up would invent
        # a quantity. The count survives because "how many holders" is still a
        # fact about it.
        widened = derive_samples(
            [{"m": {"a": 1, "b": "oops"}}],
            default_derivation([{"m": {"a": 1, "b": 2}}]))
        assert widened[0]["count(m)"] == 2 and "sum(m)" not in widened[0]


# ── absint: n-ary affine relations off the Karr domain (#3385) ───────────


_AMM_SAMPLES = [
    {"reserve0": 100, "reserve1": 50, "fees": 10},
    {"reserve0": 90, "reserve1": 55, "fees": 15},
    {"reserve0": 80, "reserve1": 70, "fees": 10},
    {"reserve0": 60, "reserve1": 60, "fees": 40},
]


class TestNAryAffineRelations:
    def test_three_variable_conservation_is_mined(self):
        # Every relational template was `combinations(names, 2)`, so
        # `reserve0 + reserve1 + fees == k` was invisible at any sample count
        # even though violating it IS the bug in a large class of findings.
        # Karr computes it over exact rationals. (#3385)
        assert conservation(_AMM_SAMPLES) == []  # no PAIR sums to a constant
        preds = {i.predicate for i in mine(_AMM_SAMPLES).invariants}
        assert "fees + reserve0 + reserve1 == 160" in preds

    def test_a_mutant_that_breaks_the_three_way_relation_is_not_mined(self):
        mutant = [*_AMM_SAMPLES[:3],
                  {"reserve0": 60, "reserve1": 60, "fees": 41}]  # one wei unaccounted
        preds = {i.predicate for i in mine(mutant).invariants}
        assert not any("reserve0 + reserve1" in p for p in preds)

    def test_coefficients_other_than_one_are_expressible(self):
        # `assets == 2*shares` is an exchange-rate law. The pairwise templates
        # only ever tested `a + b == k` and `a - b == k`, both of which move
        # here, so the relation went entirely unstated. (#3385)
        samples = [{"shares": 10, "assets": 20}, {"shares": 25, "assets": 50},
                   {"shares": 4, "assets": 8}]
        assert conservation(samples) == [] and differences(samples) == []
        assert any(i.predicate == "assets == 2*shares"
                   for i in affine_relations(samples))

    def test_the_pairwise_result_is_preserved_and_not_emitted_twice(self):
        # The 2-variable case still comes out, and only once: the hull reading
        # and the pairwise scan agree by construction now, so a duplicate would
        # be the same fact in the pool under two kinds. (#3385)
        samples = [
            {"totalAssets": 100, "fees": 0},
            {"totalAssets": 70, "fees": 30},
            {"totalAssets": 40, "fees": 60},
        ]
        preds = [i.predicate for i in mine(samples).invariants]
        assert preds.count("fees + totalAssets == 100") == 1

    def test_a_relation_forced_by_the_sample_geometry_is_withheld(self):
        # The affine hull of k points has dimension at most k-1, so two
        # observations of four variables ENTAIL three equalities whatever the
        # protocol does. Emitting those is the under-sampling artifact one
        # dimension up from what `_MIN_DISTINCT_STATES` guards. (#3385)
        thin = [{"a": 1, "b": 2, "c": 3, "d": 4}, {"a": 2, "b": 5, "c": 9, "d": 1}]
        assert affine_relations(thin) == []

    def test_under_sampled_sets_are_still_withheld(self):
        assert affine_relations([{"a": 1, "b": 2}]) == []

    def test_mined_equalities_stay_candidates(self):
        seeds = [s for s in synthesized_seeds(_AMM_SAMPLES)
                 if "reserve0" in s["invariant"]]
        assert seeds and all(s["verified"] is False for s in seeds)


# ── absint: non-numeric state and implications (#3386) ───────────────────


_ADDR_A = "0x" + "11" * 20
_ADDR_B = "0x" + "ab" * 20

_FLAG_SAMPLES = [
    {"owner": _ADDR_A, "admin": _ADDR_A, "oracle": _ADDR_B,
     "paused": True, "totalDeposits": 100, "epoch": 5},
    {"owner": _ADDR_A, "admin": _ADDR_A, "oracle": _ADDR_B,
     "paused": True, "totalDeposits": 100, "epoch": 6},
    {"owner": _ADDR_A, "admin": _ADDR_A, "oracle": _ADDR_B,
     "paused": False, "totalDeposits": 40, "epoch": 7},
    {"owner": _ADDR_A, "admin": _ADDR_A, "oracle": _ADDR_B,
     "paused": False, "totalDeposits": 70, "epoch": 8},
]


class TestNonNumericState:
    def test_address_equality_and_disequality_are_mined(self):
        # `_numeric_vars` kept only int/float cells, so booleans, addresses and
        # bytes32 were never mined at all — and address equality is load-bearing
        # in access-control and integration bugs. (#3386)
        preds = {i.predicate for i in categorical(_FLAG_SAMPLES)}
        assert "admin == owner" in preds
        assert "oracle != address(0)" in preds

    def test_a_zero_address_column_gets_no_disequality(self):
        # The claim is "never zero in any observed state". A column that WAS
        # zero must not carry it, or the miner asserts the opposite of what it
        # saw. (#3386)
        samples = [{"oracle": "0x" + "00" * 20, "n": 1},
                   {"oracle": _ADDR_B, "n": 2}]
        assert not any("!=" in i.predicate for i in categorical(samples))

    def test_a_boolean_is_a_flag_not_the_quantity_one(self):
        # `isinstance(True, int)` is True, so `paused` used to be mined as 0/1:
        # it got sign bounds and orderings against unrelated counters, none of
        # which mean anything. (#3386)
        constant = [{"paused": False, "n": 1}, {"paused": False, "n": 2}]
        preds = {i.predicate for i in mine(constant).invariants}
        assert "paused == false" in preds
        assert "paused >= 0" not in preds and "paused <= n" not in preds

    def test_a_trace_whose_only_moving_cell_is_a_flag_is_not_under_sampled(self):
        # Counting distinct states over numeric columns alone reported ONE state
        # here and withheld the whole run, even though two genuinely different
        # states were observed. (#3386)
        result = mine([{"paused": True, "cap": 10}, {"paused": False, "cap": 10}])
        assert result.status == "mined" and result.distinctStates == 2

    def test_an_address_survives_the_log_producer_as_an_identity(self):
        # Parsed as an integer, a 20-byte address entered the numeric templates
        # and produced orderings between two account numbers. (#3386)
        assert samples_from_decoded_logs([f"owner: {_ADDR_A}", "cap: 0x28"]) == [
            {"owner": _ADDR_A, "cap": 40}]


class TestConditionalInvariants:
    def test_a_relation_that_only_holds_while_paused_is_an_implication(self):
        # "When `paused`, `totalDeposits` is constant" is how protocols are
        # actually specified, and it is unreachable without splitting: the
        # relation is false on the union of the samples. (#3386)
        preds = {i.predicate for i in mine(_FLAG_SAMPLES).invariants}
        assert "paused == true ==> totalDeposits == 100" in preds
        # Not asserted unconditionally, and not dropped.
        assert "totalDeposits == 100" not in preds

    def test_a_globally_true_relation_is_not_restated_as_a_conditional(self):
        # `epoch >= 0` holds everywhere; re-emitting it under each partition is
        # the same fact wearing a hat. (#3386)
        preds = {i.predicate for i in mine(_FLAG_SAMPLES).invariants}
        assert "epoch >= 0" in preds
        assert not any(p.endswith("==> epoch >= 0") for p in preds)

    def test_a_partition_below_the_floor_yields_nothing_and_says_so(self):
        # One state per partition manufactures "invariants" exactly as the
        # module's own comment warns. The split is still reported, so a reader
        # can tell it was attempted. (#3386)
        samples = [{"phase": 0, "x": 1}, {"phase": 1, "x": 2}, {"phase": 2, "x": 3}]
        result = mine(samples)
        assert not any(i.kind == "implication" for i in result.invariants)
        assert any(s.scope == "when:phase" and s.status == "skipped"
                   for s in result.scopes)

    def test_splitting_is_restricted_to_low_cardinality_state_columns(self):
        # An address column is refused even at two values: two oracles is not
        # two protocol states, and splitting on one yields coincidences of the
        # trace that read like invariants. A counter that happened to stay small
        # is refused for the same reason. (#3386)
        samples = [
            {"oracle": _ADDR_A, "n": 7, "x": 1},
            {"oracle": _ADDR_A, "n": 9, "x": 2},
            {"oracle": _ADDR_B, "n": 11, "x": 3},
            {"oracle": _ADDR_B, "n": 13, "x": 4},
        ]
        assert implications(samples) == []

    def test_numeric_templates_are_unchanged_on_unsplit_samples(self):
        # Adding a scope must not move the global one. (#3386)
        plain = [{"a": 1, "b": 6}, {"a": 2, "b": 7}, {"a": 3, "b": 8}]
        assert ({i.predicate for i in mine(plain, split=False).invariants}
                == {i.predicate for i in mine(plain).invariants
                    if i.kind != "implication"})

    def test_implications_stay_candidates(self):
        seeds = [s for s in synthesized_seeds(_FLAG_SAMPLES) if "==>" in s["invariant"]]
        assert seeds and all(s["verified"] is False for s in seeds)


# ── absint: confidence scales with the evidence (#3387) ──────────────────


class TestConfidenceScalesWithEvidence:
    def test_a_short_trace_and_a_long_replay_are_distinguishable(self):
        # Both used to be a flat "low", so nothing downstream could tell a fuzz
        # trace from a fork-history replay when ranking what to harness. (#3387)
        few = [{"a": i, "b": i + 5} for i in range(5)]
        many = [{"a": i, "b": i + 5} for i in range(1200)]

        def gap(samples):
            return next(i for i in mine(samples).invariants
                        if i.predicate == "b - a == 5")

        assert gap(few).confidence == "low"
        assert gap(many).confidence == "high"
        assert gap(many).distinctStates == 1200

    def test_the_supporting_count_travels_on_the_seed(self):
        # The bucket alone is opaque; the number is what makes it auditable.
        seeds = synthesized_seeds([{"a": i, "b": i + 5} for i in range(12)])
        assert seeds and all(s["distinctStates"] == 12 for s in seeds)
        assert any(s["confidence"] == "medium" for s in seeds)

    def test_a_single_variable_bound_is_weaker_than_a_joint_relation(self):
        # Three distinct values of one variable is weaker evidence than an
        # ordering that survived three distinct JOINT states, and flattening the
        # two lets the cheapest template outrank the informative ones. (#3387)
        result = mine([{"a": i, "b": i + 5} for i in range(12)])
        by_pred = {i.predicate: i for i in result.invariants}
        assert by_pred["b - a == 5"].confidence == "medium"
        assert by_pred["a >= 0"].confidence == "low"

    def test_repeating_one_state_is_not_more_evidence(self):
        # Scaled on DISTINCT states for the same reason the gate counts that
        # way: a run that logged one state a thousand times observed once.
        trace = [{"a": i % 3, "b": (i % 3) + 5} for i in range(900)]
        gap = next(i for i in mine(trace).invariants if i.predicate == "b - a == 5")
        assert gap.distinctStates == 3 and gap.confidence == "low"

    def test_the_floor_still_applies_at_every_confidence(self):
        assert mine([{"a": 1, "b": 6}]).status == "skipped"

    def test_confidence_orders_the_queue_rather_than_only_labelling_it(self):
        # A consumer that takes the head of the list must get the best-supported
        # candidates, not whichever template happened to run first. (#3387)
        result = mine([{"a": i, "b": i + 5} for i in range(1200)])
        ranks = [("low", "medium", "high").index(i.confidence)
                 for i in result.invariants]
        assert ranks == sorted(ranks, reverse=True)
        assert result.invariants[0].predicate == "b - a == 5"

    def test_high_confidence_is_still_not_verified(self):
        # Evidence strength, never proof. (#3387)
        seeds = synthesized_seeds([{"a": i, "b": i + 5} for i in range(1200)])
        assert any(s["confidence"] == "high" for s in seeds)
        assert all(s["verified"] is False for s in seeds)


# ── absint: implied candidates are suppressed at emit time (#3388) ───────


#: `v` and `w` are pinned; `x` moves, so the set clears the distinct-state gate
#: without any of the three relations over `v` and `w` being independent.
_PINNED = [{"v": 5, "w": 3, "x": 1000}, {"v": 5, "w": 3, "x": 2000}]


class TestRedundancySuppression:
    def test_two_pinned_variables_do_not_also_yield_their_gap_and_their_sum(self):
        # `bounds` gave `v == 5` / `w == 3`, `differences` gave `v - w == 2` and
        # `conservation` gave `v + w == 8` — three ways of saying one thing, and
        # a rich sample set turns that into a combinatorial pile the harness
        # inherits. (#3388)
        preds = {i.predicate for i in mine(_PINNED).invariants}
        assert {"v == 5", "w == 3"} <= preds
        assert "v - w == 2" not in preds
        assert "v + w == 8" not in preds
        # The templates themselves are untouched: suppression is an emit-time
        # decision over the pool, not a rewrite of what each pass can see.
        assert any(i.predicate == "v - w == 2" for i in differences(_PINNED))
        assert any(i.predicate == "v + w == 8" for i in conservation(_PINNED))

    def test_the_stronger_of_two_mutually_entailed_forms_is_retained(self):
        # `v >= 0` is implied by `v == 5`, and `w <= v` by the pair of pins.
        # Keeping the weaker form as well says nothing new. (#3388)
        preds = {i.predicate for i in mine(_PINNED).invariants}
        assert "v >= 0" not in preds and "w <= v" not in preds
        assert "x >= 0" in preds  # x is NOT pinned, so its bound is independent

    def test_the_suppressed_count_is_reported(self):
        # "empty ≠ clean" one level down: a short result list can mean "few
        # relations hold" or "many hold and most were implied", and only the
        # count separates them. A list would just be the pile again. (#3388)
        result = mine(_PINNED)
        assert result.suppressed == 3
        assert "suppressed" in result.notes
        assert result.to_dict()["suppressed"] == 3

    def test_no_genuinely_independent_relation_is_dropped(self):
        # The regression guard: three unrelated relations over disjoint variable
        # pairs, each of a different shape, are all independent — so suppression
        # must keep every one. `a`, `d` and `g` vary independently, so the hull
        # has exactly these three constraints and nothing is forced by the
        # sample geometry. (#3388)
        samples = [
            {"a": a, "b": a + 5, "d": d, "c": 5 * d, "g": g, "h": g}
            for a, d, g in [(1, 2, 7), (2, 8, 9), (3, 4, 4),
                            (4, 12, 11), (5, 6, 3), (6, 10, 8)]
        ]
        preds = {i.predicate for i in mine(samples).invariants}
        assert "b - a == 5" in preds        # a constant gap
        assert "c == 5*d" in preds          # an affine relation with a coefficient
        assert "g == h" in preds            # an equality
        # `a == b - 5` restates the gap and IS dropped, which is the point.
        assert "a == b - 5" not in preds

    def test_a_flat_variable_is_deliberately_not_called_non_decreasing(self):
        # `monotonic` requires the variable to have actually MOVED, so a nonce
        # that stayed flat in the sampled window is unmined. That is a decision,
        # not an oversight: "a constant is non-decreasing" claims a direction the
        # window never demonstrated, and `bounds` already reports the constant.
        # The cost is real, and only a wider window fixes it. (#3388)
        flat = [{"nonce": 4, "x": 1}, {"nonce": 4, "x": 2}]
        assert not any("nonce" in i.predicate for i in monotonic(flat))
        assert any(i.predicate == "x is non-decreasing" for i in monotonic(flat))
        assert any(i.predicate == "nonce == 4" for i in mine(flat).invariants)

    def test_downstream_houdini_behaviour_is_unchanged(self):
        # Suppression reduces what REACHES the filter; it does not change the
        # filter. Houdini splits on INDUCTIVENESS, and a redundant invariant is
        # perfectly inductive — which is exactly why it had to be removed here
        # rather than left for the filter. (#3388)
        mined = mine(_PINNED)
        kept = discharged_seeds(mined, [])
        assert len(kept) == len(mined.invariants)
        assert all(s["verified"] is False for s in kept)
        assert {s["dischargeVerdict"] for s in kept} == {"unknown"}


# ── absint: per-function pre/post-conditions, the InvCon+ idea (#3389) ───


_WITHDRAWS = [
    {"function": "withdraw", "args": {"amount": 10},
     "pre": {"balance": 100, "totalSupply": 100},
     "post": {"balance": 90, "totalSupply": 90}},
    {"function": "withdraw", "args": {"amount": 30},
     "pre": {"balance": 90, "totalSupply": 90},
     "post": {"balance": 60, "totalSupply": 60}},
    {"function": "withdraw", "args": {"amount": 20},
     "pre": {"balance": 60, "totalSupply": 60},
     "post": {"balance": 40, "totalSupply": 40}},
    # Called once, so its three scopes cannot clear the distinct-state floor.
    {"function": "sweep", "args": {},
     "pre": {"balance": 40, "totalSupply": 40},
     "post": {"balance": 40, "totalSupply": 40}},
]


class TestPerFunctionMining:
    def test_precondition_postcondition_and_effect_are_all_mined(self):
        # Every template took a FLAT sample list, so nothing partitioned by call
        # site and none of these three shapes was reachable — even though they
        # are exactly what a fuzz assertion or a CVL rule looks like. (#3389)
        result = mine([], calls=_WITHDRAWS)
        by_scope: dict[str, set[str]] = {}
        for inv in result.invariants:
            by_scope.setdefault(inv.scope, set()).add(inv.predicate)
        assert "amount <= balance" in by_scope["function:withdraw:pre"]
        assert "balance == totalSupply" in by_scope["function:withdraw:post"]
        assert "amount + delta(balance) == 0" in by_scope["function:withdraw:delta"]

    def test_a_mutant_effect_is_not_mined(self):
        # The last call burns one wei less than it was asked to, so the effect
        # law is false and must not be emitted. (#3389)
        mutant = [*_WITHDRAWS[:2],
                  {"function": "withdraw", "args": {"amount": 20},
                   "pre": {"balance": 60, "totalSupply": 60},
                   "post": {"balance": 41, "totalSupply": 41}}]
        preds = {i.predicate for i in mine([], calls=mutant).invariants}
        assert "amount + delta(balance) == 0" not in preds

    def test_a_rarely_called_function_yields_a_reason_not_an_artifact(self):
        # Two observations of one function manufacture "invariants" exactly as
        # the flat case does; the guard is per partition and the reason is
        # recorded. (#3389)
        result = mine([], calls=_WITHDRAWS)
        assert not any(i.scope.startswith("function:sweep") for i in result.invariants)
        sweep = [s for s in result.scopes if s.function == "sweep"]
        assert len(sweep) == 3
        assert all(s.status == "skipped" and "distinct observed states" in s.skippedReason
                   for s in sweep)
        # `samples`/`distinctStates` describe the GLOBAL set, which this run has
        # none of; quoting them would read "mined N candidates from 0 distinct
        # states of 0 samples". (#3389)
        assert "0 sample(s)" not in result.notes
        assert "global state mining was withheld" in result.notes

    def test_the_scope_travels_with_the_seed(self):
        # A per-function relation is NOT a global one; a consumer that cannot
        # tell them apart attaches a precondition to the wrong place. (#3389)
        seed = next(s for s in synthesized_seeds([], calls=_WITHDRAWS)
                    if s.get("scope") == "function:withdraw:pre")
        assert seed["function"] == "withdraw"
        assert seed["context"] == "holds before withdraw"
        assert seed["verified"] is False

    def test_global_mining_is_unchanged_by_adding_a_scope(self):
        # This adds a scope, it does not replace the existing one. (#3389)
        flat = [{"balance": 100, "totalSupply": 100},
                {"balance": 90, "totalSupply": 90}]
        alone = {i.predicate for i in mine(flat).invariants}
        with_calls = {i.predicate for i in mine(flat, calls=_WITHDRAWS).invariants
                      if i.scope == "global"}
        assert alone == with_calls

    def test_a_labelled_fuzz_trace_is_a_transition_source(self):
        # The label has to come from somewhere. A harness that logs
        # `console.log("function", "withdraw")` beside its cells labels its
        # trace, and the decoded-log producer now carries that through. (#3389)
        samples = samples_from_decoded_logs([
            "function: deposit", "balance: 0",
            "function: deposit", "balance: 50",
            "function: deposit", "balance: 90",
        ])
        assert samples[0] == {"function": "deposit", "balance": 0}
        calls = call_transitions_from_states(samples)
        assert [c.function for c in calls] == ["deposit", "deposit"]
        assert calls[0].pre == {"balance": 0} and calls[0].post == {"balance": 50}
        preds = {i.predicate for i in mine(samples, calls=calls).invariants}
        assert "delta(balance) >= 0" in preds

    def test_the_label_is_not_mined_as_state(self):
        # `function` names the call, not the state: mining it would report "the
        # trace called withdraw" as an invariant. (#3389)
        samples = [{"function": "a", "x": 1}, {"function": "b", "x": 2}]
        assert not any("function" in i.predicate for i in mine(samples).invariants)

    def test_malformed_transition_records_are_skipped_not_raised(self):
        # The records come from a replay or a trace decode; one unreadable entry
        # must not take the p5 lane down. (#3389)
        assert call_transitions([
            {"function": "ok", "pre": {"a": 1}, "post": {"a": 2}},
            {"function": "", "pre": {}, "post": {}},        # no label
            {"function": "x", "pre": "not a mapping", "post": {}},
            "not a record",
            CallTransition(function="direct", pre={"a": 1}, post={"a": 2}),
        ]) == [
            CallTransition(function="ok", pre={"a": 1}, post={"a": 2}, args={}),
            CallTransition(function="direct", pre={"a": 1}, post={"a": 2}),
        ]

    def test_a_call_only_run_still_derives_terms(self):
        # The derivation plan is read off whatever states the run has. Planning
        # from the (empty) global sample list left the per-function scopes with
        # no derived terms at all, even though the ledger aggregate is exactly
        # as useful before `withdraw` as it is globally. (#3384 / #3389)
        calls = [
            {"function": "withdraw", "args": {"amount": 10},
             "pre": {"balances": {"a": 60, "b": 40}},
             "post": {"balances": {"a": 50, "b": 40}}},
            {"function": "withdraw", "args": {"amount": 30},
             "pre": {"balances": {"a": 50, "b": 40}},
             "post": {"balances": {"a": 20, "b": 40}}},
            {"function": "withdraw", "args": {"amount": 5},
             "pre": {"balances": {"a": 20, "b": 40}},
             "post": {"balances": {"a": 15, "b": 40}}},
        ]
        preds = {i.predicate for i in mine([], calls=calls).invariants}
        assert "amount + delta(sum(balances)) == 0" in preds

    def test_an_unlabelled_step_is_dropped_not_attributed(self):
        # A transition credited to the wrong function produces a precondition
        # for a function that never had it, which is worse than one fewer
        # scope. (#3389)
        assert call_transitions_from_states(
            [{"function": "a", "x": 1}, {"x": 2}, {"function": "c", "x": 3}]
        ) == [CallTransition(function="c", pre={"x": 2}, post={"x": 3})]
