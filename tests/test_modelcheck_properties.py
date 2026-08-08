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
        """No actions is an UNANSWERED question, not a deadlock.

        This used to emit `always(false)` — a property that always fails — so a
        run that extracted no actions reported the protocol deadlocked on the
        strength of having found nothing. That is the vacuous-pass problem with
        its sign flipped, and it is worse: it manufactures a violation. (#3641)
        """
        p = no_deadlock([])
        assert p.uncheckable
        assert "always(false)" not in p.formula

    def test_no_deadlock_drops_actions_the_spec_does_not_declare(self):
        """`enabled(<name the spec never declares>)` is a QNT404, and Quint
        aborts the whole module on the first error. (#3641)"""
        p = no_deadlock(["mint", "getMetadata"], declared={"mint", "init"})
        assert "enabled(mint)" in p.formula
        assert "getMetadata" not in p.formula
        assert "getMetadata" in p.description  # the drop is stated
        assert not p.uncheckable

    def test_no_deadlock_is_uncheckable_when_nothing_intersects(self):
        p = no_deadlock(["getMetadata"], declared={"init", "step"})
        assert p.uncheckable
        assert "enabled(" not in p.formula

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
