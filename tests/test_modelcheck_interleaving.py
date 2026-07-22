"""Multi-actor / tx-ordering interleaving model (#2085)."""

from __future__ import annotations

from audit_core.modelcheck.interleaving import front_run_pairs, interleaving_spec


class TestInterleavingSpec:
    def test_module_and_actor_var(self):
        m = interleaving_spec("Amm", ["alice", "bob"], ["swap"])
        assert "module Amm {" in m.spec
        assert "var actor: str" in m.spec

    def test_step_explores_all_actor_action_pairs(self):
        m = interleaving_spec("Amm", ["alice", "bob"], ["swap", "addLiquidity"])
        # Every (action, actor) combination appears in step.
        assert 'swap("alice")' in m.spec
        assert 'swap("bob")' in m.spec
        assert 'addLiquidity("alice")' in m.spec

    def test_observable_variable(self):
        m = interleaving_spec("Amm", ["a"], ["swap"], observable="reserve")
        assert "var reserve: int" in m.spec

    def test_ordering_property_named(self):
        m = interleaving_spec("Amm", ["a"], ["swap"])
        assert m.property_name == "ordering_independent"
        assert "val ordering_independent" in m.spec

    def test_history_tracks_moves(self):
        m = interleaving_spec("Amm", ["a"], ["swap"])
        assert "var history: List[str]" in m.spec

    def test_defaults_when_empty(self):
        m = interleaving_spec("Amm", [], [])
        assert 'swap("alice")' in m.spec  # default actors/action


class TestFrontRunPairs:
    def test_enumerates_candidates(self):
        pairs = front_run_pairs(["attacker"], ["swap"])
        assert ("swap", "attacker", "swap") in pairs

    def test_count(self):
        # 2 actions × 1 actor × 2 actions = 4 candidate front-run interleavings.
        pairs = front_run_pairs(["m"], ["swap", "mint"])
        assert len(pairs) == 4
