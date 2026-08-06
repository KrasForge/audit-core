"""ICE inductive-invariant synthesis, seeded from pipeline traces (#3357)."""

from __future__ import annotations

from audit_core.logic.absint.houdini import (
    PROVEN,
    UNKNOWN,
    Transition,
    assign,
    assign_const,
    filter_candidates,
    havoc_transition,
    shift,
    update_transition,
)
from audit_core.logic.absint.ice import (
    IMPLICATION,
    NEGATIVE,
    POSITIVE,
    examples_from_pipeline,
    strengthen_unknown,
    synthesize,
)
from audit_core.phases.p5_dynamic_analysis.invariant_derivation import (
    _closed_fragment,
    _ice_strengthening,
)
from audit_core.phases.p5_dynamic_analysis.invariant_render import (
    transitions_from_writes,
)

#: A rebasing vault: `total` is re-pointed at the backing on every rebase, so
#: `shares <= total` is NOT inductive alone — a post-image only knows the new
#: `total` came from `backing`, and nothing relates `shares` to `backing`.
#: `shares <= backing` is the strengthening, and nothing proposed it.
REBASE = update_transition("rebase", [assign("total", "backing")])

#: The p5 fuzz lane's state dumps, in the `samples_from_forge_json` shape.
SAMPLES = [
    {"shares": 10, "backing": 50, "total": 50},
    {"shares": 30, "backing": 70, "total": 60},
    {"shares": 60, "backing": 90, "total": 90},
]

PROPERTY = "shares <= total"


def _examples(**kwargs):
    return examples_from_pipeline(
        state_samples=SAMPLES, ordered=True, transitions=[REBASE], **kwargs)


class TestTheLoopClosesOnWhatHoudiniCannot:
    def test_a_property_houdini_leaves_unknown_gets_a_strengthening(self):
        # Houdini is a filter: it returns the strongest inductive SUBSET of the
        # pool and can never invent a predicate the pool did not contain. The
        # property here needs `shares <= backing`, which no template, Datalog
        # rule or miner proposed, so it sat in the unknown bucket and went to the
        # fuzz lane. That is the gap ICE closes.
        alone = filter_candidates([{"invariant": PROPERTY}], [REBASE])
        assert [v.verdict for v in alone.verdicts] == [UNKNOWN]

        result = synthesize(PROPERTY, [REBASE], _examples())
        assert result.converged is True
        assert "shares <= backing" in result.strengthening
        assert result.verified is True

    def test_the_strengthening_goes_back_into_the_same_pool(self):
        # The wiring, not just the synthesis: the Aux has to reach the filter
        # that could not decide without it, and the pool has to move.
        run = strengthen_unknown([{"invariant": PROPERTY}], [REBASE], _examples())
        assert run.status == "run"
        assert run.strengthened == (PROPERTY,)
        assert [v.verdict for v in run.before.verdicts] == [UNKNOWN]
        proven = {v.expression for v in run.after.proven}
        assert PROPERTY in proven
        assert run.after.fuzz_queue == ()
        assert "went from 0 to" in run.notes

    def test_nothing_to_strengthen_is_a_skipped_run_not_an_empty_one(self):
        run = strengthen_unknown(
            [{"invariant": "cap == 5"}], [havoc_transition("poke", ["x"])],
            _examples())
        assert run.status == "skipped"
        assert "no candidate landed unknown" in run.skippedReason


class TestTheThreeExampleKinds:
    def test_every_kind_is_sourced_from_a_pipeline_artifact(self):
        # The examples are read out of what the pipeline already produced, never
        # hand-authored: p5 state dumps, the transition model, a Houdini
        # refutation, a p6 replay.
        refuted = filter_candidates(
            [{"invariant": "drained <= 0"}],
            [update_transition("drain", [shift("drained", 5)])])
        examples = examples_from_pipeline(
            state_samples=SAMPLES, ordered=True, transitions=[REBASE],
            houdini_result=refuted,
            exploit_states=[{"shares": 999, "backing": 1, "total": 1}])
        kinds = {kind: [e for e in examples if e.kind == kind]
                 for kind in (POSITIVE, NEGATIVE, IMPLICATION)}
        assert len(kinds[POSITIVE]) == 3
        assert {e.source for e in kinds[POSITIVE]} == {"p5-state-samples"}
        assert {e.source for e in kinds[IMPLICATION]} == {
            "p5-state-samples", "transition-model"}
        assert {e.source for e in kinds[NEGATIVE]} == {
            "houdini-refutation", "p6-exploit-replay"}
        # A refutation's negative carries the predicate it breaks, so it is not
        # mistaken for a state that is bad for some other property.
        assert any(e.violates == "drained <= 0" for e in kinds[NEGATIVE])

    def test_a_reverting_transition_produces_no_implication_pair(self):
        # Under checked arithmetic an underflowing execution REVERTS, so it has
        # no post-state. Without this the learner was handed `locked = -10` as a
        # reachable state and widened its positive set around an execution the
        # EVM would have rolled back — a fabricated positive, which is the worst
        # example an ICE loop can be fed.
        drain = update_transition("drain", [shift("locked", -10)])
        examples = examples_from_pipeline(
            state_samples=[{"locked": 0}, {"locked": 5}], transitions=[drain])
        assert [e for e in examples if e.kind == IMPLICATION] == []

    def test_a_repeated_state_is_one_observation(self):
        examples = examples_from_pipeline(
            state_samples=[{"a": 1}, {"a": 1}, {"a": 1}])
        assert len([e for e in examples if e.kind == POSITIVE]) == 1

    def test_an_implication_the_hypothesis_breaks_widens_the_positive_set(self):
        # The counterexample that makes the result INDUCTIVE rather than merely
        # consistent: a successor the hypothesis rejects proves the hypothesis is
        # too strong, and the concrete witness says which state it wrongly
        # excluded. `a + b == 10` holds on both observed states and is broken by
        # the transition's own image, so the successor joins the positive set and
        # the next round learns a weaker, and this time inductive, conjunction.
        settle = update_transition("settle", [assign_const("a", 3)])
        examples = examples_from_pipeline(
            state_samples=[{"a": 1, "b": 9}, {"a": 2, "b": 8}],
            transitions=[settle])
        result = synthesize("a <= 9", [settle], examples)
        # Two rounds: the first learned the conservation law and the second one
        # did not, because the two successors joined the positive set and broke
        # it. Four positives, not the two the pipeline supplied.
        assert result.rounds == 2
        assert result.positives == 4
        assert "a + b == 10" not in result.strengthening


class TestScopeIsEnforcedRatherThanGlossed:
    def test_an_external_call_puts_a_function_out_of_the_closed_fragment(self):
        # ICE inherits whatever transition model it is given, and on a
        # call-abstracted transition it discovers invariants of the ABSTRACTION.
        # The function is reported out-of-fragment instead of being fed to the
        # teacher and silently proven.
        opaque = Transition(
            "settle", REBASE.post, effects=REBASE.effects,
            external_calls=("token.transfer",))
        result = synthesize(PROPERTY, [REBASE, opaque], _examples())
        assert result.out_of_fragment == ("settle (calls token.transfer)",)
        assert result.verified is False
        assert "out of the closed fragment" in result.notes

    def test_a_wholly_open_fragment_is_skipped(self):
        opaque = Transition(
            "settle", REBASE.post, effects=REBASE.effects,
            external_calls=("pool.swap",))
        result = synthesize(PROPERTY, [opaque], _examples())
        assert result.status == "skipped"
        assert "invariant of the abstraction" in result.skippedReason

    def test_arithmetic_that_can_leave_the_word_size_is_not_verified(self):
        # A relation sound over ℤ can be unsound under wraparound, and the effect
        # vocabulary is exact-ℤ. The observed envelope is the "proven
        # non-wrapping range"; a transition whose image leaves it makes the
        # result a candidate rather than a verified one.
        drain = update_transition("drain", [shift("locked", -10)])
        examples = examples_from_pipeline(
            state_samples=[{"locked": 0, "cap": 100}, {"locked": 5, "cap": 100}])
        result = synthesize("locked <= cap", [drain], examples)
        assert result.wraparound == ("drain moves locked outside uint256",)
        assert result.verified is False
        assert all(seed["verified"] is False for seed in result.seeds())


class TestItDegradesRatherThanGuessing:
    def test_a_starved_run_says_so_instead_of_learning_from_one_state(self):
        # Over a single state every pair sums to a constant and every variable
        # equals its own value, so a hypothesis learned there describes the
        # sample set rather than the protocol.
        result = synthesize(
            PROPERTY, [REBASE],
            examples_from_pipeline(state_samples=SAMPLES[:1]))
        assert result.status == "skipped"
        assert "fewer than two distinct positive states" in result.skippedReason

    def test_a_property_false_on_an_observed_state_is_refuted_concretely(self):
        # Initiation before preservation. A property already false where the
        # pipeline looked is not a property to strengthen, and reporting it as
        # "the hypothesis space fell short" would send an auditor hunting a
        # missing Aux instead of at the counterexample in front of them.
        result = synthesize("shares >= total", [REBASE], _examples())
        assert result.initiation is False
        assert result.refuted is True
        assert result.verified is False
        assert result.counterexample == (("backing", 50), ("shares", 10),
                                         ("total", 50))
        assert "on an observed state" in result.notes

    def test_a_known_bad_state_the_result_still_admits_blocks_verification(self):
        bad = {"shares": 10, "backing": 90, "total": 90}
        result = synthesize(
            PROPERTY, [REBASE],
            examples_from_pipeline(
                state_samples=SAMPLES, ordered=True, transitions=[REBASE],
                exploit_states=[bad]))
        assert result.converged is True
        assert result.admitted == ("p6-exploit-replay",)
        assert result.verified is False
        assert "still admits a known-bad state" in result.notes

    def test_an_unreadable_property_is_skipped(self):
        result = synthesize(
            "reserve0() * reserve1() >= kLast()", [REBASE], _examples())
        assert result.status == "skipped"
        assert "not expressible" in result.skippedReason

    def test_no_transition_model_is_skipped(self):
        result = synthesize(PROPERTY, [], _examples())
        assert result.status == "skipped"
        assert "no transition model" in result.skippedReason


class TestTheArtifactBlock:
    def test_a_verified_run_says_what_verified_does_not_mean(self):
        result = synthesize(PROPERTY, [REBASE], _examples())
        block = result.to_dict()
        assert block["status"] == "run"
        assert block["verified"] is True
        assert block["initiation"] is True
        assert block["examples"]["positive"] == 3
        assert block["examples"]["sources"] == [
            "p5-state-samples", "transition-model"]
        assert all(seed["verified"] is True for seed in block["candidates"])
        assert all(seed["strengthens"] == PROPERTY for seed in block["candidates"])
        # Inductive over the closed fragment and true everywhere we looked is a
        # real result, and it is not invariance. The notes must not let the two
        # be read as the same thing.
        assert "not the same as established from deployment" in block["notes"]

    def test_the_run_block_carries_both_filter_passes(self):
        block = strengthen_unknown(
            [{"invariant": PROPERTY}], [REBASE], _examples()).to_dict()
        assert block["before"]["unknown"] == 1
        assert block["after"]["proven"] >= 1
        assert block["strengthened"] == [PROPERTY]
        assert block["properties"][0]["property"] == PROPERTY


class TestThePipelineWiring:
    """The p5 derivation is ICE's consumer, and it must not lie about the scope."""

    SRC = """
    pragma solidity ^0.8.20;
    contract Vault {
        uint256 public shares;
        uint256 public backing;
        uint256 public total;
        function rebase() external { total = backing; }
        function settle(address t) external { IERC20(t).transfer(msg.sender, 1); }
    }
    """

    def test_a_function_that_calls_out_is_tagged_out_of_fragment(self):
        # `transitions_from_writes` builds a havoc per function and says nothing
        # about external calls. Handing that straight to ICE would let a
        # call-abstracted function pass as closed and a strengthening come back
        # verified on a model that never modelled the call — the exact failure
        # the closed-fragment rule exists to prevent.
        tagged = _closed_fragment(
            transitions_from_writes({"rebase": ["total"], "settle": []}),
            [("src/Vault.sol", self.SRC)])
        by_name = {t.name: t for t in tagged}
        assert by_name["rebase"].external_calls == ()
        assert by_name["settle"].external_calls

    def test_a_using_for_library_helper_does_not_open_the_fragment(self):
        # `amount.toUint128()` matches the call shape and hands control to
        # nobody. Re-running the raw regex here rather than sharing taint's
        # filter would shrink the closed fragment on a contract that never calls
        # out, which costs ICE every property on such a target.
        src = """
        contract Math {
            uint256 public total;
            function bump(uint256 amount) external { total = amount.toUint128(); }
        }
        """
        tagged = _closed_fragment(
            transitions_from_writes({"bump": ["total"]}), [("src/Math.sol", src)])
        assert tagged[0].external_calls == ()

    def test_a_function_with_no_parsed_body_is_out_of_fragment_too(self):
        # "We could not read it" must not read as "it does nothing", which is what
        # an untagged havoc would have meant.
        tagged = _closed_fragment(transitions_from_writes({"ghost": ["x"]}), [])
        assert tagged[0].external_calls == ("no parsed body, so nothing models it",)

    def test_the_derivation_needs_grounded_positives_before_it_runs_ice(self):
        # A loop with no observed state learns the sample set rather than the
        # protocol, so the pass returns nothing instead of a hypothesis.
        assert _ice_strengthening([{"invariant": PROPERTY}], None,
                                  {"rebase": ["total"]}, []) is None
        assert _ice_strengthening([{"invariant": PROPERTY}], SAMPLES, None,
                                  []) is None

    def test_the_derivation_runs_ice_over_the_closed_fragment(self):
        run = _ice_strengthening(
            [{"invariant": PROPERTY}], SAMPLES, {"rebase": ["total"]},
            [("src/Vault.sol", self.SRC)], ordered=True)
        assert run is not None
        assert run.status in ("run", "skipped")


class TestTheTeacherIsTheRelationalCheck:
    def test_the_strengthening_is_proven_in_a_relational_domain(self):
        # ICE is only worth having because the teacher can decide a relational
        # candidate at all. Before #3356 every conjunct of an accounting Aux
        # landed unknown in the interval domain and no loop could ever close.
        result = synthesize(PROPERTY, [REBASE], _examples())
        proven = {v.expression: v.domain for v in result.result.verdicts
                  if v.verdict == PROVEN}
        assert proven[PROPERTY] == "zone"
        assert proven["shares <= backing"] == "zone"
