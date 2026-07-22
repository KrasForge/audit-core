"""Prove access-control unreachability via CHC / graph reachability (#2096)."""

from __future__ import annotations

from audit_core.logic.reachability import (
    access_control_query,
    is_reachable,
    violations,
)

# untrusted `deposit` reaches the privileged `_upgrade` via `_internalCall`;
# `withdraw` cannot reach it (no path).
GRAPH = {
    "deposit": {"_internalCall"},
    "_internalCall": {"_upgrade"},
    "withdraw": {"_settle"},
    "_settle": set(),
}


class TestReachable:
    def test_reachable_with_witness(self):
        r = is_reachable(GRAPH, "deposit", "_upgrade")
        assert r.reachable
        assert r.witness == ("deposit", "_internalCall", "_upgrade")

    def test_unreachable_is_proved(self):
        r = is_reachable(GRAPH, "withdraw", "_upgrade")
        assert not r.reachable
        assert r.proved_unreachable
        assert r.witness == ()

    def test_self_reachable(self):
        r = is_reachable(GRAPH, "deposit", "deposit")
        assert r.reachable and r.witness == ("deposit",)


class TestAccessControlQuery:
    def test_finds_the_violation(self):
        results = access_control_query(GRAPH, ["deposit", "withdraw"], ["_upgrade"])
        viol = violations(results)
        assert len(viol) == 1
        assert viol[0].source == "deposit" and viol[0].sink == "_upgrade"

    def test_all_unreachable_no_violations(self):
        results = access_control_query(GRAPH, ["withdraw"], ["_upgrade"])
        assert violations(results) == []


class TestSerialization:
    def test_reachable_to_dict_has_witness(self):
        d = is_reachable(GRAPH, "deposit", "_upgrade").to_dict()
        assert d["reachable"] is True and "witness" in d

    def test_unreachable_to_dict_has_proof(self):
        d = is_reachable(GRAPH, "withdraw", "_upgrade").to_dict()
        assert d["reachable"] is False and "proof" in d
