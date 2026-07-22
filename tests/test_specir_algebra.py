"""SpecIR algebra — compose invariants for cross-instance harnesses (#2066)."""

from __future__ import annotations

from audit_core.specir import BinaryOp, BinOp, Lit, eq, ge, get, pretty
from audit_core.specir_algebra import (
    compose_library,
    conjoin,
    disjoin,
    on_instance,
    relate_instances,
    retarget,
)

# Library terms, written against the abstract "target" alias.
SOLVENCY = ge(get("target", "totalAssets"), get("target", "totalLiabilities"))
CONST_PRODUCT = ge(get("target", "reserve0"), get("target", "reserve1"))


class TestRetarget:
    def test_on_instance_specializes_alias(self):
        t = on_instance(SOLVENCY, "vaultA")
        assert pretty(t) == "(vaultA.totalAssets() >= vaultA.totalLiabilities())"

    def test_retarget_mapping(self):
        t = retarget(SOLVENCY, {"target": "V"})
        assert "V.totalAssets()" in pretty(t)

    def test_untouched_targets_unchanged(self):
        mixed = ge(get("a", "x"), get("target", "y"))
        t = retarget(mixed, {"target": "B"})
        assert pretty(t) == "(a.x() >= B.y())"

    def test_retarget_reaches_into_args_and_old(self):
        from audit_core.specir import old, var
        term = ge(get("target", "balanceOf", var("u")), old(get("target", "cap")))
        t = on_instance(term, "T")
        assert "T.balanceOf(u)" in pretty(t) and "old(T.cap())" in pretty(t)


class TestConjunction:
    def test_conjoin_folds(self):
        t = conjoin([SOLVENCY, CONST_PRODUCT])
        assert isinstance(t, BinOp) and t.op is BinaryOp.AND

    def test_empty_conjunction_is_true(self):
        assert conjoin([]) == Lit(True)

    def test_empty_disjunction_is_false(self):
        assert disjoin([]) == Lit(False)

    def test_single_term_passthrough(self):
        assert conjoin([SOLVENCY]) == SOLVENCY


class TestCrossInstance:
    def test_relate_instances_builds_pairwise_property(self):
        # Two vaults must report equal totalAssets.
        template = get("target", "totalAssets")
        t = relate_instances(template, "vaultA", "vaultB", eq)
        assert pretty(t) == "(vaultA.totalAssets() == vaultB.totalAssets())"

    def test_compose_library_multiprotocol(self):
        # A vault-that-is-also-an-AMM: both terms, one deployment, one property.
        t = compose_library([SOLVENCY, CONST_PRODUCT], "hybrid")
        rendered = pretty(t)
        assert "hybrid.totalAssets()" in rendered
        assert "hybrid.reserve0()" in rendered
        assert isinstance(t, BinOp) and t.op is BinaryOp.AND
