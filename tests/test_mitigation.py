"""Minimal mitigation cut-set over the attack tree (#2090)."""

from __future__ import annotations

import pytest

from audit_core.logic.mitigation import (
    minimal_cut_set,
    paths_from_attack_tree,
)

pytestmark = pytest.mark.usefixtures("reference_logos")


class TestCutSet:
    def test_single_common_leaf_breaks_all(self):
        # Every path shares "flash-loan" → cutting it alone suffices.
        paths = [{"flash-loan", "price-manip"}, {"flash-loan", "reentrancy"}]
        cut = minimal_cut_set(paths)
        assert cut.mitigations == {"flash-loan"}
        assert cut.optimal
        assert cut.breaks_all(paths)

    def test_disjoint_paths_need_one_each(self):
        paths = [{"a"}, {"b"}, {"c"}]
        cut = minimal_cut_set(paths)
        assert cut.mitigations == {"a", "b", "c"}
        assert cut.breaks_all(paths)

    def test_minimality(self):
        # {x} hits both; the solver must not return {x, y}.
        paths = [{"x", "y"}, {"x", "z"}]
        cut = minimal_cut_set(paths)
        assert len(cut.mitigations) == 1
        assert cut.mitigations == {"x"}

    def test_no_paths_is_trivial(self):
        cut = minimal_cut_set([])
        assert cut.mitigations == frozenset()
        assert cut.method == "trivial"

    def test_to_dict(self):
        d = minimal_cut_set([{"a", "b"}]).to_dict()
        assert d["size"] == 1 and d["optimal"] is True


class TestGreedyFallback:
    def test_large_instance_uses_greedy(self):
        # 25 distinct leaves > exact limit → greedy, still a valid cut.
        paths = [{f"leaf{i}"} for i in range(25)]
        cut = minimal_cut_set(paths)
        assert cut.method == "greedy"
        assert cut.breaks_all(paths)


class TestExtraction:
    def test_paths_from_attack_tree(self):
        scenarios = [
            {"preconditions": ["a", "b"]},
            {"leaves": ["c"]},
        ]
        paths = paths_from_attack_tree(scenarios)
        assert paths == [{"a", "b"}, {"c"}]
