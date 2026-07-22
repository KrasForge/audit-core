"""Invariant → runtime-monitor lowering (p2→p10) (#2115)."""

from __future__ import annotations

import pytest

from audit_core.invariant_monitor import (
    lower_invariant,
    lower_invariants,
    lower_predicate,
    negate_op,
    parse_atoms,
)
from audit_core.monitor_dsl import Constraint, EventMatch


class TestNegateOp:
    @pytest.mark.parametrize("op,neg", [
        (">=", "<"), ("<=", ">"), (">", "<="), ("<", ">="), ("==", "!="), ("!=", "=="),
    ])
    def test_negation(self, op, neg):
        assert negate_op(op) == neg

    def test_rejects_non_operator(self):
        with pytest.raises(ValueError):
            negate_op("+")


class TestParseAtoms:
    def test_single(self):
        assert parse_atoms("assets >= liabilities") == [("assets", ">=", "liabilities")]

    def test_conjunction(self):
        atoms = parse_atoms("amount > 0 && amount <= cap")
        assert atoms == [("amount", ">", "0"), ("amount", "<=", "cap")]

    def test_conservation_lhs_expr(self):
        assert parse_atoms("a + b == 100") == [("a + b", "==", "100")]

    def test_drops_disjunction(self):
        assert parse_atoms("x < 0 || x > 10") == []

    def test_and_keyword(self):
        assert parse_atoms("x >= 0 and y >= 0") == [("x", ">=", "0"), ("y", ">=", "0")]


class TestLowerPredicate:
    def test_solvency_fires_on_violation(self):
        eps = lower_predicate("assets >= liabilities", name="solvency")
        assert len(eps) == 1
        body = eps[0].body
        assert isinstance(body, EventMatch)
        assert body.event == "Block"
        # Fires when assets < liabilities (the negation).
        assert body.constraints == (Constraint("assets", "<", "liabilities"),)

    def test_conservation_check(self):
        eps = lower_predicate("totalSupply == sumBalances", name="conservation")
        body = eps[0].body
        assert isinstance(body, EventMatch)
        assert body.constraints == (Constraint("totalSupply", "!=", "sumBalances"),)

    def test_conjunction_one_monitor_per_atom(self):
        eps = lower_predicate("amount > 0 && amount <= cap", name="bound")
        assert [e.name for e in eps] == ["bound_1", "bound_2"]

    def test_provenance_carried(self):
        eps = lower_predicate("x >= 0", name="nonneg", kind="bound", source="invariant-synthesis")
        prov = eps[0].provenance
        assert prov["invariant"] == "x >= 0"
        assert prov["kind"] == "bound" and prov["source"] == "invariant-synthesis"

    def test_severity(self):
        eps = lower_predicate("x >= 0", severity="critical")
        assert eps[0].severity == "critical"


class TestLowerInvariant:
    def test_from_string(self):
        assert len(lower_invariant("a <= b")) == 1

    def test_from_seed_dict(self):
        seed = {"invariant": "fees + totalAssets == 100", "kind": "conservation",
                "source": "invariant-synthesis"}
        eps = lower_invariant(seed)
        assert eps[0].provenance["kind"] == "conservation"

    def test_from_duck_typed_object(self):
        class Inv:
            predicate = "debt <= collateral"
            kind = "ordering"
            source = "p2"
        eps = lower_invariant(Inv())
        assert eps[0].provenance["invariant"] == "debt <= collateral"
        assert eps[0].provenance["kind"] == "ordering"

    def test_unparseable_returns_empty(self):
        assert lower_invariant("funds are eventually withdrawable") == []


class TestLowerInvariantsProducer:
    def test_mixed_lowerable_and_not(self):
        invs = [
            "assets >= liabilities",
            {"invariant": "a + b == k"},
            "x < 0 || x > 10",  # disjunction → skipped
            "some prose invariant",  # no atom → skipped
        ]
        art = lower_invariants(invs)
        assert art["summary"]["invariants"] == 4
        assert art["summary"]["monitors"] == 2
        assert art["summary"]["skipped"] == 2
        assert all("reason" in s for s in art["skipped"])

    def test_monitor_dicts_have_events(self):
        art = lower_invariants(["assets >= liabilities"])
        assert art["monitors"][0]["events"] == ["Block"]
