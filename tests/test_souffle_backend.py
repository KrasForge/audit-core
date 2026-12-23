"""Optional Soufflé backend + pure-Python fallback (#2009).

Soufflé is not installed in CI, so these tests exercise the fallback path (which
must produce the same least model as a Soufflé run). The translation handed to the
binary lives in Logos and is tested there against Soufflé itself.
"""

from __future__ import annotations

from audit_core.logic.souffle import (
    backend_in_use,
    solve_datalog,
    souffle_available,
)

RULES = """
reach(A, B) :- edge(A, B).
reach(A, C) :- edge(A, B), reach(B, C).
"""

FACTS = {"edge": [("a", "b"), ("b", "c"), ("c", "d")]}


class TestAvailability:
    def test_not_available_in_ci(self):
        assert souffle_available() is False
        assert backend_in_use() == "python"


class TestFallbackCorrectness:
    def test_transitive_closure_via_fallback(self):
        out = solve_datalog(RULES, FACTS, outputs=["reach"], backend="auto")
        assert ("a", "d") in out["reach"]
        assert ("a", "b") in out["reach"]
        assert ("b", "d") in out["reach"]
        # No spurious edges.
        assert ("d", "a") not in out["reach"]

    def test_python_backend_forced(self):
        out = solve_datalog(RULES, FACTS, outputs=["reach"], backend="python")
        assert ("a", "d") in out["reach"]

    def test_souffle_backend_falls_back_when_absent(self):
        # backend="souffle" but binary absent → falls back, never crashes.
        out = solve_datalog(RULES, FACTS, outputs=["reach"], backend="souffle")
        assert ("a", "d") in out["reach"]

    def test_negation_stratified(self):
        rules = """
        hasout(X) :- edge(X, Y).
        node(X) :- edge(X, Y).
        node(Y) :- edge(X, Y).
        sink(X) :- node(X), !hasout(X).
        """
        out = solve_datalog(rules, {"edge": [("a", "b"), ("b", "c")]}, outputs=["sink"])
        assert ("c",) in out["sink"]  # c has no outgoing edge
        assert ("a",) not in out["sink"]
