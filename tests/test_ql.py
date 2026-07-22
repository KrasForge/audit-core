"""Friendly QL-like query surface over the Datalog engine (#2080)."""

from __future__ import annotations

from audit_core.logic.ql import Program, QLAtom, Rel

edge = Rel("edge")
reach = Rel("reach")
node = Rel("node")
hasout = Rel("hasout")
sink = Rel("sink")


class TestCompilation:
    def test_single_atom_body(self):
        clause = reach("A", "B") <= edge("A", "B")
        assert clause.render() == "reach(A, B) :- edge(A, B)."

    def test_conjunction(self):
        clause = reach("A", "C") <= (edge("A", "B") & reach("B", "C"))
        assert clause.render() == "reach(A, C) :- edge(A, B), reach(B, C)."

    def test_literal_vs_variable(self):
        # lowercase-initial arg is a literal, uppercase is a variable.
        clause = node("X") <= edge("X", "alice")
        assert clause.render() == 'node(X) :- edge(X, "alice").'

    def test_negation(self):
        clause = sink("X") <= (node("X") & ~hasout("X"))
        assert clause.render() == "sink(X) :- node(X), !hasout(X)."

    def test_program_datalog_text(self):
        prog = Program([
            reach("A", "B") <= edge("A", "B"),
            reach("A", "C") <= (edge("A", "B") & reach("B", "C")),
        ])
        dl = prog.datalog()
        assert "reach(A, B) :- edge(A, B)." in dl
        assert "reach(A, C) :- edge(A, B), reach(B, C)." in dl


class TestExecution:
    def test_transitive_closure(self):
        prog = Program([
            reach("A", "B") <= edge("A", "B"),
            reach("A", "C") <= (edge("A", "B") & reach("B", "C")),
        ])
        out = prog.run({"edge": [("a", "b"), ("b", "c"), ("c", "d")]}, outputs=["reach"])
        assert ("a", "d") in out["reach"]
        assert ("d", "a") not in out["reach"]

    def test_negation_query(self):
        prog = Program([
            hasout("X") <= edge("X", "Y"),
            node("X") <= edge("X", "Y"),
            node("Y") <= edge("X", "Y"),
            sink("X") <= (node("X") & ~hasout("X")),
        ])
        out = prog.run({"edge": [("a", "b"), ("b", "c")]}, outputs=["sink"])
        assert ("c",) in out["sink"]
        assert ("a",) not in out["sink"]


class TestAtomOps:
    def test_invert_toggles_negation(self):
        a = QLAtom("p", ("X",))
        assert (~a).negated is True
        assert (~~a).negated is False

    def test_empty_program(self):
        assert Program().datalog() == ""
