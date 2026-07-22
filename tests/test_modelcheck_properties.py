"""Liveness / deadlock temporal properties (#2084)."""

from __future__ import annotations

from audit_core.modelcheck.properties import (
    as_quint_defs,
    eventually_reaches,
    funds_recoverable,
    no_deadlock,
    no_permanent_lock,
)


class TestProperties:
    def test_funds_recoverable_is_liveness(self):
        p = funds_recoverable("balance", "canWithdraw")
        assert p.kind == "liveness"
        assert "always(" in p.formula and "eventually(" in p.formula
        assert "balance > 0" in p.formula

    def test_no_permanent_lock(self):
        p = no_permanent_lock("paused", "unpause_enabled")
        assert p.name == "no_permanent_lock"
        assert "paused implies eventually(unpause_enabled)" in p.formula

    def test_no_deadlock_disjoins_actions(self):
        p = no_deadlock(["deposit", "withdraw"])
        assert p.kind == "deadlock"
        assert "enabled(deposit) or enabled(withdraw)" in p.formula

    def test_no_deadlock_empty(self):
        p = no_deadlock([])
        assert "always(false)" in p.formula

    def test_eventually_reaches(self):
        p = eventually_reaches("settled")
        assert p.formula == "eventually(settled)"

    def test_to_dict(self):
        d = funds_recoverable("b", "w").to_dict()
        assert set(d) == {"name", "kind", "formula", "description"}


class TestRendering:
    def test_as_quint_defs(self):
        props = [funds_recoverable("b", "w"), no_deadlock(["a"])]
        out = as_quint_defs(props)
        assert "temporal funds_recoverable =" in out
        assert "temporal no_deadlock =" in out
        assert "// liveness:" in out

    def test_empty(self):
        assert as_quint_defs([]) == ""
