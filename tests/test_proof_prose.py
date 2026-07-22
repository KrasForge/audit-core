"""Proof-term → report-prose seam (#2076)."""

from __future__ import annotations

from audit_core.proof import chain_proof, invariant_proof, leaf, step
from audit_core.proof_prose import seed_root_cause, to_report_block, to_root_cause

PROOF = step(
    "readonly(getPrice, reserve) holds",
    "readonly(F, V) :- reads(F, V), dirty(V)",
    [leaf('reads("getPrice", "reserve")'), leaf('dirty("reserve")')],
)


class TestRootCauseProse:
    def test_conclusion_facts_and_rules(self):
        prose = to_root_cause(PROOF)
        assert prose.startswith("readonly(getPrice, reserve) holds because")
        assert 'reads("getPrice", "reserve")' in prose
        assert "derived via" in prose
        assert prose.endswith(".")

    def test_deterministic(self):
        assert to_root_cause(PROOF) == to_root_cause(PROOF)

    def test_leaf_proof(self):
        assert to_root_cause(leaf("owner is trusted")) == "owner is trusted (a given precondition)."

    def test_two_givens_use_and(self):
        p = step("c", "R", [leaf("a"), leaf("b")])
        assert "a and b" in to_root_cause(p)

    def test_three_givens_use_oxford(self):
        p = step("c", "R", [leaf("a"), leaf("b"), leaf("d")])
        assert "a, b, and d" in to_root_cause(p)


class TestReportBlock:
    def test_block_shape(self):
        block = to_report_block(PROOF)
        assert block["title"] == "Root cause"
        assert block["source"] == "proof-term"
        assert block["givens"] and block["rules"]
        assert block["derivation"]["conclusion"].startswith("readonly")
        assert "[via" in block["derivationText"]

    def test_invariant_and_chain_proofs_render(self):
        inv = to_report_block(invariant_proof("x >= y", "violated", ["counterexample at x=1"]))
        assert "violated" in inv["prose"]
        chain = to_report_block(chain_proof("drain", ["loan", "manipulate"]))
        assert "drain" in chain["prose"]


class TestSeed:
    def test_seed_uses_proof_when_present(self):
        assert seed_root_cause(PROOF).startswith("readonly")

    def test_seed_falls_back_without_proof(self):
        assert seed_root_cause(None, fallback="hand-written") == "hand-written"
