"""Minimal-privilege set — role/permission minimization (#2091)."""

from __future__ import annotations

from audit_core.logic.privilege import minimize_all, minimize_role


class TestMinimizeRole:
    def test_needed_is_union_of_action_requirements(self):
        actions = {"deposit": {"PAUSER"}, "sweep": {"TREASURER"}}
        r = minimize_role("keeper", actions, granted={"PAUSER", "TREASURER"})
        assert r.needed == {"PAUSER", "TREASURER"}
        assert r.is_least_privilege

    def test_over_broad_grants_detected(self):
        actions = {"deposit": {"PAUSER"}}
        r = minimize_role("keeper", actions, granted={"PAUSER", "UPGRADER", "MINTER"})
        assert r.over_broad == {"UPGRADER", "MINTER"}
        assert not r.is_least_privilege

    def test_removable_escalation_privileges(self):
        actions = {"deposit": {"PAUSER"}}
        r = minimize_role(
            "keeper", actions, granted={"PAUSER", "UPGRADER"},
            escalation={"UPGRADER", "MINTER"},
        )
        # UPGRADER is granted, unneeded, and escalation-enabling → removable.
        assert r.removable_escalation == {"UPGRADER"}

    def test_no_actions_means_everything_over_broad(self):
        r = minimize_role("dead-role", {}, granted={"X", "Y"})
        assert r.over_broad == {"X", "Y"}
        assert r.needed == frozenset()

    def test_to_dict(self):
        r = minimize_role("r", {"a": {"P"}}, granted={"P"})
        d = r.to_dict()
        assert d["isLeastPrivilege"] is True and d["needed"] == ["P"]


class TestMinimizeAll:
    def test_multiple_roles(self):
        roles = {
            "admin": {"actions": {"pause": ["PAUSER"]}, "granted": ["PAUSER", "UPGRADER"]},
            "user": {"actions": {"deposit": ["NONE"]}, "granted": ["NONE"]},
        }
        results = minimize_all(roles, escalation={"UPGRADER"})
        by_role = {r.role: r for r in results}
        assert by_role["admin"].removable_escalation == {"UPGRADER"}
        assert by_role["user"].is_least_privilege
