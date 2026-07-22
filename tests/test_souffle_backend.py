"""Optional Soufflé backend + pure-Python fallback (#2009).

Soufflé is not installed in CI, so these tests exercise the fallback path (which
must produce the same least model as a Soufflé run) and unit-test the translation
that would be handed to the binary.
"""

from __future__ import annotations

from audit_core.logic.souffle import (
    backend_in_use,
    emit_souffle,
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


class TestSouffleEmission:
    def test_emits_decls_facts_rules_outputs(self):
        prog = emit_souffle(RULES, FACTS, outputs=["reach"])
        assert ".decl reach(x0:symbol, x1:symbol)" in prog
        assert ".decl edge(x0:symbol, x1:symbol)" in prog
        assert 'edge("a", "b").' in prog
        assert "reach(A, B) :- edge(A, B)." in prog
        assert ".output reach" in prog

    def test_negation_rendered_with_bang(self):
        rules = "sink(X) :- node(X), !hasout(X)."
        prog = emit_souffle(rules, {}, outputs=["sink"])
        assert "!hasout(X)" in prog

    def test_string_escaping(self):
        prog = emit_souffle("r(X) :- p(X).", {"p": [('a "quoted" b',)]}, outputs=["r"])
        assert '\\"quoted\\"' in prog
