"""Houdini — the inductiveness filter over the candidate invariant pool (#3093)."""

from __future__ import annotations

from audit_core.logic.absint.houdini import (
    PROVEN,
    REFUTED,
    UNKNOWN,
    Transition,
    filter_candidates,
    havoc_transition,
    houdini,
    parse_candidate,
)
from audit_core.logic.absint.interval import Interval, IntervalDomain

TOP = IntervalDomain().top()


def _cands(*expressions: str):
    out = []
    for i, e in enumerate(expressions):
        c = parse_candidate(e, id=f"c{i + 1}")
        assert c is not None, e
        out.append(c)
    return out


def _swap(store):
    """``x' = y, y' = x`` — preserves ``x <= 100`` only if ``y`` is bounded too."""
    return {"x": store.get("y", TOP), "y": store.get("x", TOP)}


def _add_500(store):
    """``x' = x + 500`` — an unchecked accrual that escapes any bound on ``x``."""
    x = store.get("x", TOP)
    return {"x": Interval(x.lo + 500, x.hi + 500)}


class TestParseCandidate:
    def test_getter_call_and_bare_name_are_the_same_cell(self):
        c = parse_candidate("totalSupply() <= cap")
        assert c is not None
        assert c.left == "totalSupply" and c.right == "cap"

    def test_unrepresentable_candidate_is_withheld(self):
        # A product is outside the interval fragment. Approximating it would let a
        # candidate be "proven" on a reading of it the auditor never wrote — the
        # domain must decline instead. (#3093)
        assert parse_candidate("reserve0() * reserve1() >= kLast()") is None
        assert parse_candidate("totalAssets") is None


class TestHoudiniSplit:
    def test_mutually_inductive_pair_survives(self):
        # `invariant_discharge` abstracts every opaque term as a fresh non-negative
        # real, so it cannot decide any candidate whose truth depends on the
        # transition — every real candidate went to p5 as a fuzz target. Houdini
        # discharges the pool as one conjunction: `x <= 100` and `y <= 100` are
        # inductive together under `x' = y, y' = x`. (#3093)
        result = houdini(_cands("x <= 100", "y <= 100"), [Transition("swap", _swap)])
        assert {v.verdict for v in result.verdicts} == {PROVEN}
        assert result.fuzz_queue == ()

    def test_one_at_a_time_check_would_discard_it(self):
        # The same candidate alone is not inductive: without `y <= 100` the
        # post-image of `x` is ⊤. This is why the filter is a mutual fixpoint and
        # not a per-candidate check — the pair above is recovered, this is not. (#3093)
        result = houdini(_cands("x <= 100"), [Transition("swap", _swap)])
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]
        assert result.fuzz_queue == ("x <= 100",)

    def test_refuted_candidate_carries_an_abstract_counterexample(self):
        # A candidate the abstract post-image escapes is a p6 lead, and must arrive
        # with the state that escaped rather than as a bare "false". (#3093)
        result = houdini(_cands("x <= 100"), [Transition("accrue", _add_500)])
        (verdict,) = result.verdicts
        assert verdict.verdict == REFUTED
        assert verdict.transition == "accrue"
        assert verdict.counterexample == {"x": "[500, 600]"}
        # An over-approximation cannot witness a concrete state, so the verdict has
        # to say so — a refutation here is a lead, never a reported finding.
        assert "confirm" in verdict.reason

    def test_unknown_residue_is_the_fuzz_queue(self):
        # The coarse single-function abstraction: a cell no function writes is
        # inductive and leaves the harness; a written cell stays in the queue
        # instead of being guessed either way. (#3093)
        result = houdini(
            _cands("totalAssets <= 100", "cap == 5"),
            [havoc_transition("deposit", ["totalAssets()"])])
        assert result.fuzz_queue == ("totalAssets <= 100",)
        assert [v.expression for v in result.proven] == ["cap == 5"]


class TestHoudiniWithholdsRatherThanGuesses:
    def test_no_transition_abstraction_is_skipped_not_a_discharged_pool(self):
        # With no transition every candidate is vacuously inductive. Reporting a
        # fully proven pool there would be the loudest possible false green:
        # empty ≠ clean, so the run is skipped and everything stays unknown. (#3093)
        result = houdini(_cands("x <= 100"), [])
        assert result.status == "skipped"
        assert result.skipped_reason
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]
        assert result.to_dict()["proven"] == 0

    def test_bottom_post_image_is_not_a_proof(self):
        # Every candidate holds vacuously over an unreachable (⊥) abstract state, so
        # one degenerate transition abstraction could otherwise discharge the whole
        # pool. The verdict is withheld instead. (#3093)
        empty = Transition("degenerate", lambda s: {"x": Interval(1, 0)})
        result = houdini(_cands("x <= 100"), [empty])
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]

    def test_transition_that_raises_degrades_to_unknown(self):
        # A transition abstraction that blows up must degrade, never abort the run —
        # and must not leave the candidates it would have broken looking proven. (#3093)
        def _boom(store):
            raise RuntimeError("no transition relation for this function")

        result = houdini(_cands("x <= 100"), [Transition("mint", _boom)])
        assert result.status == "run"
        assert result.degraded == ("mint",)
        assert [v.verdict for v in result.verdicts] == [UNKNOWN]
        assert "could not be evaluated" in result.verdicts[0].reason

    def test_proven_without_an_initial_state_says_only_inductive(self):
        # Inductiveness alone is not invariance: with no initial state supplied the
        # notes must not let a run claim the candidate holds from deployment. (#3093)
        result = houdini(_cands("x <= 100", "y <= 100"), [Transition("swap", _swap)])
        assert result.initiation_checked is False
        assert "initiation not checked" in result.notes

    def test_candidate_false_in_the_initial_state_is_refuted(self):
        # A candidate that does not hold at deployment is not an invariant however
        # inductive it is, and assuming it would poison every other verdict — so it
        # leaves the pool before the loop starts. (#3093)
        result = houdini(
            _cands("x >= 5"), [Transition("tick", lambda s: s)],
            init={"x": Interval(0, 0)})
        (verdict,) = result.verdicts
        assert verdict.verdict == REFUTED
        assert verdict.transition == "<init>"
        assert result.initiation_checked is True


class TestFilterCandidates:
    def test_reads_every_candidate_source_shape_and_keeps_order(self):
        # The pool comes from four independent producers with three different key
        # names; a filter that reads only one of them silently proves nothing for
        # the rest. Input order is preserved so verdicts zip back onto the pool. (#3093)
        result = filter_candidates(
            [
                {"expression": "totalAssets() >= totalSupply()"},
                {"invariant": "cap == 5"},
                {"predicate": "reserve0() * reserve1() >= kLast()"},
            ],
            [Transition("tick", lambda s: s)])
        assert [v.id for v in result.verdicts] == ["cand-1", "cand-2", "cand-3"]
        assert result.verdicts[1].verdict == PROVEN
        # The unparseable candidate is unknown, never proven — the domain's
        # inability to read it says nothing about its truth.
        assert result.verdicts[2].verdict == UNKNOWN
        assert "interval domain" in result.verdicts[2].reason

    def test_artifact_block_reports_the_three_way_split(self):
        # A run has to be able to state how much of the candidate pool was
        # discharged statically, otherwise the filter is invisible to the report and
        # p5 keeps sizing its harness by the raw pool. (#3093)
        block = filter_candidates(
            [{"expression": "cap == 5"}, {"expression": "x <= 100"}],
            [havoc_transition("deposit", ["x"])]).to_dict()
        assert block["status"] == "run"
        assert block["candidatesConsidered"] == 2
        assert (block["proven"], block["refuted"], block["unknown"]) == (1, 0, 1)
        assert block["fuzzQueue"] == ["x <= 100"]
        assert "proven inductive" in block["notes"]
