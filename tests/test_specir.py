"""SpecIR — the homoiconic invariant term IR (#2062)."""

from __future__ import annotations

import dataclasses

import pytest

from audit_core import specir
from audit_core.specir import (
    BinaryOp,
    BinOp,
    Get,
    accessors,
    forall,
    free_targets,
    ge,
    get,
    implies,
    land,
    lit,
    old,
    pretty,
    sub,
)

# Invariant: totalAssets never decreases across an action (a term, not a string).
NON_DECREASING = ge(get("vault", "totalAssets"), old(get("vault", "totalAssets")))

# forall user. balanceOf(user) <= totalSupply
BALANCE_BOUNDED = forall(
    "user", "holders",
    implies(lit(True), ge(get("token", "totalSupply"), get("token", "balanceOf", specir.var("user")))),
)


class TestTermConstruction:
    def test_terms_are_frozen_value_objects(self):
        t = get("vault", "totalAssets")
        assert isinstance(t, Get)
        with pytest.raises(dataclasses.FrozenInstanceError):
            t.accessor = "x"  # type: ignore[misc]

    def test_binop_carries_enum(self):
        t = ge(lit(1), lit(2))
        assert isinstance(t, BinOp)
        assert t.op is BinaryOp.GE

    def test_equality_is_structural(self):
        assert get("v", "a") == get("v", "a")
        assert get("v", "a") != get("v", "b")


class TestPretty:
    def test_accessor(self):
        assert pretty(get("vault", "totalAssets")) == "vault.totalAssets()"

    def test_old_framing(self):
        assert pretty(old(get("vault", "x"))) == "old(vault.x())"

    def test_binop_infix_with_parens(self):
        assert pretty(sub(lit(5), lit(3))) == "(5 - 3)"

    def test_non_decreasing_reads_naturally(self):
        assert pretty(NON_DECREASING) == "(vault.totalAssets() >= old(vault.totalAssets()))"

    def test_quantifier(self):
        out = pretty(BALANCE_BOUNDED)
        assert out.startswith("forall user in holders.")
        assert "token.balanceOf(user)" in out

    def test_bool_literal(self):
        assert pretty(lit(True)) == "true"
        assert pretty(land(lit(True), lit(False))) == "(true && false)"


class TestAnalysis:
    def test_accessors_collected(self):
        assert accessors(NON_DECREASING) == {("vault", "totalAssets")}

    def test_accessors_across_quantifier_and_args(self):
        assert accessors(BALANCE_BOUNDED) == {
            ("token", "totalSupply"),
            ("token", "balanceOf"),
        }

    def test_free_targets(self):
        mixed = ge(get("a", "x"), get("b", "y"))
        assert free_targets(mixed) == {"a", "b"}


class TestComposition:
    def test_terms_nest_and_compose(self):
        # The point of an IR: build bigger properties from smaller terms.
        conj = land(NON_DECREASING, BALANCE_BOUNDED)
        assert isinstance(conj, BinOp) and conj.op is BinaryOp.AND
        assert accessors(conj) >= {("vault", "totalAssets"), ("token", "totalSupply")}
