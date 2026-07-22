"""Homoiconic proof terms threaded beyond findings (#2075)."""

from __future__ import annotations

from audit_core.logic import Datalog
from audit_core.proof import (
    ProofTerm,
    chain_proof,
    from_derivation,
    invariant_proof,
    leaf,
    step,
)


class TestProofTerm:
    def test_leaf_and_step(self):
        p = step("c", "R", [leaf("a"), leaf("b")])
        assert not p.is_leaf
        assert p.leaves() == ["a", "b"]
        assert p.rules() == ["R"]

    def test_explain_renders_tree(self):
        p = step("c", "R", [leaf("a")])
        out = p.explain()
        assert "c  [via R]" in out
        assert "a  [given]" in out

    def test_to_dict_round_trips_structure(self):
        p = step("c", "R", [leaf("a")])
        d = p.to_dict()
        assert d["conclusion"] == "c" and d["rule"] == "R"
        assert d["premises"][0]["conclusion"] == "a"

    def test_nested_leaves_deduplicated(self):
        p = step("top", "R", [step("m", "S", [leaf("x"), leaf("x")]), leaf("y")])
        assert p.leaves() == ["x", "y"]
        assert p.rules() == ["R", "S"]


class TestFromDerivation:
    def test_bridges_datalog_proof(self):
        engine = Datalog().add_rules("q(X) :- p(X).\nr(X) :- q(X).\n")
        engine.add_fact("p", ("a",))
        model = engine.run(provenance=True)
        pt = from_derivation(model.why("r", ("a",)))
        assert isinstance(pt, ProofTerm)
        assert 'p("a")' in pt.leaves()
        assert len(pt.rules()) == 2

    def test_none_derivation(self):
        assert from_derivation(None) is None


class TestInvariantProof:
    def test_held(self):
        p = invariant_proof("totalAssets >= liabilities", "held", ["fuzz: 0 counterexamples"])
        assert "invariant held" in p.conclusion
        assert p.leaves() == ["fuzz: 0 counterexamples"]
        assert p.rules() == ["discharge:held"]


class TestChainProof:
    def test_chain_replays_order(self):
        p = chain_proof("drain vault", ["flash loan", "manipulate price", "redeem"])
        assert "goal reached: drain vault" in p.conclusion
        # The spine descends through the three steps.
        text = p.explain()
        assert "step 1: flash loan" in text
        assert "step 3: redeem" in text
        assert p.rules() == ["chain-goal", "chain-step-1", "chain-step-2", "chain-step-3"]

    def test_empty_chain(self):
        p = chain_proof("goal", [])
        assert "goal reached: goal" in p.conclusion
