"""Model-checked invariant discovery → seeds (#2087)."""

from __future__ import annotations

from audit_core.modelcheck.driver import ModelCheckResult
from audit_core.modelcheck.invariant_mining import (
    mine_verified,
    verified_seeds,
    violated_invariants,
)

RESULTS = [
    ModelCheckResult("quint", "holds", "solvent"),
    ModelCheckResult("quint", "holds", "no_negative_balance"),
    ModelCheckResult("quint", "violated", "fair_ordering"),
    ModelCheckResult("none", "skipped", "monotone_supply"),
    ModelCheckResult("quint", "holds", "solvent"),  # duplicate
]


class TestMining:
    def test_only_held_invariants_seeded(self):
        verified = mine_verified(RESULTS)
        names = {v.invariant for v in verified}
        assert names == {"solvent", "no_negative_balance"}

    def test_deduplicated(self):
        assert len(mine_verified(RESULTS)) == 2

    def test_skipped_and_violated_excluded(self):
        names = {v.invariant for v in mine_verified(RESULTS)}
        assert "monotone_supply" not in names  # skipped
        assert "fair_ordering" not in names     # violated

    def test_seed_shape(self):
        seed = mine_verified(RESULTS)[0].to_seed()
        assert seed["verified"] is True
        assert seed["source"] == "model-check"
        assert seed["confidence"] == "high"


class TestSeeds:
    def test_verified_seeds(self):
        seeds = verified_seeds(RESULTS)
        assert all(s["verified"] for s in seeds)
        assert {s["invariant"] for s in seeds} == {"solvent", "no_negative_balance"}


class TestViolated:
    def test_violated_are_findings_not_seeds(self):
        assert violated_invariants(RESULTS) == ["fair_ordering"]
