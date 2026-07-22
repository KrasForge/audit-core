"""Incremental / differential evaluation of the logic layer (#2077)."""

from __future__ import annotations

from audit_core.logic.incremental import DifferentialDatalog

RULES = """
reach(A, B) :- edge(A, B).
reach(A, C) :- edge(A, B), reach(B, C).
"""


class TestDifferential:
    def test_added_edge_adds_reachability(self):
        d = DifferentialDatalog(RULES)
        base = {"edge": [("a", "b"), ("b", "c")]}
        delta = d.evaluate(base, added={"edge": [("c", "d")]}, removed={}, outputs=["reach"])
        # New reach tuples through c->d.
        assert ("c", "d") in delta.added["reach"]
        assert ("a", "d") in delta.added["reach"]
        assert delta.removed["reach"] == set()

    def test_removed_edge_removes_reachability(self):
        d = DifferentialDatalog(RULES)
        base = {"edge": [("a", "b"), ("b", "c")]}
        delta = d.evaluate(base, added={}, removed={"edge": [("b", "c")]}, outputs=["reach"])
        assert ("b", "c") in delta.removed["reach"]
        assert ("a", "c") in delta.removed["reach"]

    def test_no_change_is_empty_delta(self):
        d = DifferentialDatalog(RULES)
        base = {"edge": [("a", "b")]}
        delta = d.evaluate(base, added={}, removed={}, outputs=["reach"])
        assert delta.is_empty


class TestShortCircuit:
    def test_irrelevant_predicate_short_circuits(self):
        d = DifferentialDatalog(RULES)
        # 'unrelated' feeds no rule body → outputs cannot change → empty, no eval.
        assert d.touches_rules({"unrelated"}) is False
        base = {"edge": [("a", "b")]}
        delta = d.evaluate(base, added={"unrelated": [("x",)]}, removed={}, outputs=["reach"])
        assert delta.is_empty

    def test_relevant_predicate_touches_rules(self):
        d = DifferentialDatalog(RULES)
        assert d.touches_rules({"edge"}) is True


class TestDeltaShape:
    def test_to_dict(self):
        d = DifferentialDatalog(RULES)
        delta = d.evaluate({"edge": [("a", "b")]}, {"edge": [("b", "c")]}, {}, ["reach"])
        out = delta.to_dict()
        assert "added" in out and "reach" in out["added"]
