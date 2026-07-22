"""Lower SpecIR to the p5 property backends (#2063)."""

from __future__ import annotations

from audit_core.specir import forall, ge, get, implies, lit, old, var
from audit_core.specir_lower import (
    ASSERTION_BACKENDS,
    BACKENDS,
    lower,
    lower_all,
)

# totalAssets never decreases across an action.
NON_DECREASING = ge(get("vault", "totalAssets"), old(get("vault", "totalAssets")))

# forall user. totalSupply >= balanceOf(user)
QUANTIFIED = forall(
    "user", "holders",
    ge(get("token", "totalSupply"), get("token", "balanceOf", var("user"))),
)


class TestAssertionBackends:
    def test_foundry_assertion(self):
        out = lower(NON_DECREASING, "foundry")
        assert out.ok
        assert out.code == "assert((vault.totalAssets() >= _pre_vault_totalAssets));"

    def test_old_becomes_a_snapshot(self):
        out = lower(NON_DECREASING, "halmos")
        assert out.snapshots == (("_pre_vault_totalAssets", "vault.totalAssets()"),)

    def test_implies_desugars(self):
        out = lower(implies(lit(True), ge(get("v", "x"), lit(0))), "smtchecker")
        assert out.code == "assert((!(true) || ((v.x() >= 0))));"

    def test_quantifier_degrades_with_reason_for_assertions(self):
        for backend in ASSERTION_BACKENDS:
            out = lower(QUANTIFIED, backend)
            assert not out.ok
            assert "quantified" in out.skipped_reason
            assert out.code == ""


class TestScribble:
    def test_scribble_annotation_with_old(self):
        out = lower(NON_DECREASING, "scribble")
        assert out.code == "/// #if_succeeds (vault.totalAssets() >= old(vault.totalAssets()));"

    def test_scribble_supports_quantifier(self):
        out = lower(QUANTIFIED, "scribble")
        assert out.ok
        assert "forall (uint user in holders)" in out.code


class TestCertora:
    def test_certora_invariant(self):
        out = lower(NON_DECREASING, "certora")
        assert out.ok
        assert out.code.startswith("invariant specIR()")
        assert "@old" in out.code


class TestLowerAll:
    def test_every_backend_covered(self):
        results = lower_all(NON_DECREASING)
        assert set(results) == set(BACKENDS)
        # A non-quantified property lowers on every backend.
        assert all(r.ok for r in results.values())

    def test_quantified_splits_supported_vs_not(self):
        results = lower_all(QUANTIFIED)
        assert results["scribble"].ok and results["certora"].ok
        assert not results["foundry"].ok

    def test_to_dict_shape(self):
        d = lower(NON_DECREASING, "foundry").to_dict()
        assert d["backend"] == "foundry" and "code" in d and "snapshots" in d
        skipped = lower(QUANTIFIED, "foundry").to_dict()
        assert "skippedReason" in skipped and "code" not in skipped


def test_unknown_backend_raises():
    import pytest

    with pytest.raises(ValueError):
        lower(NON_DECREASING, "nosuch")
