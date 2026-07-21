"""Tests for the embedded Datalog engine (#1985)."""

from __future__ import annotations

import pytest

from audit_core.logic import Datalog, DatalogError, parse_program, solve


def test_transitive_closure() -> None:
    m = solve(
        """
        edge("a", "b").
        edge("b", "c").
        edge("c", "d").
        path(X, Y) :- edge(X, Y).
        path(X, Y) :- path(X, Z), edge(Z, Y).
        """,
    )
    paths = set(m.query("path"))
    assert ("a", "b") in paths
    assert ("a", "c") in paths
    assert ("a", "d") in paths
    assert ("b", "d") in paths
    # No spurious reverse edges.
    assert ("d", "a") not in paths
    assert len(paths) == 6


def test_multi_way_join() -> None:
    m = solve(
        """
        parent("tom", "bob").
        parent("bob", "ann").
        male("tom").
        male("bob").
        grandfather(G, C) :- parent(G, P), parent(P, C), male(G).
        """,
    )
    assert m.query("grandfather") == [("tom", "ann")]


def test_stratified_negation() -> None:
    m = solve(
        """
        node("a"). node("b"). node("c").
        reachable("a").
        reachable("b").
        orphan(N) :- node(N), not reachable(N).
        """,
    )
    assert m.query("orphan") == [("c",)]


def test_negation_over_derived_predicate_is_stratified() -> None:
    # `has_drain` is derived; `sink_no_drain` negates it — a lower stratum, so
    # this must evaluate cleanly (the shape #1990 relies on).
    m = solve(
        """
        inflow("reward").
        inflow("escrow").
        outflow("escrow").
        has_drain(N) :- outflow(N).
        sink_no_drain(N) :- inflow(N), not has_drain(N).
        """,
    )
    assert m.query("sink_no_drain") == [("reward",)]


def test_non_stratifiable_program_raises() -> None:
    with pytest.raises(DatalogError, match="stratif"):
        solve(
            """
            p(X) :- q(X).
            q(X) :- r(X), not p(X).
            r("x").
            """,
        )


def test_unsafe_head_variable_rejected() -> None:
    with pytest.raises(DatalogError, match="unsafe"):
        parse_program("q(X, Y) :- p(X).")


def test_unsafe_negation_variable_rejected() -> None:
    with pytest.raises(DatalogError, match="unsafe"):
        parse_program("q(X) :- p(X), not r(Y).")


def test_symbolic_constant_and_string_are_the_same_value() -> None:
    # bare `chainlink` and "chainlink" denote the same interned value.
    m = solve(
        """
        uses_oracle("V", chainlink).
        needs_staleness_check(C) :- uses_oracle(C, "chainlink").
        """,
    )
    assert m.query("needs_staleness_check") == [("V",)]


def test_anonymous_wildcard_does_not_join_across_positions() -> None:
    m = solve(
        """
        pair("a", "x").
        pair("b", "y").
        has_second(V) :- pair(_, V).
        any_pair(K) :- pair(K, _).
        """,
    )
    assert set(m.query("has_second")) == {("x",), ("y",)}
    assert set(m.query("any_pair")) == {("a",), ("b",)}


def test_numeric_constants_pass_through() -> None:
    m = solve(
        """
        candidate("V", "share_solvency", "accounting", 9).
        ranked(Id, Sev) :- candidate(_, Id, _, Sev).
        """,
    )
    assert m.query("ranked") == [("share_solvency", 9)]


def test_programmatic_facts_plus_text_rules() -> None:
    eng = Datalog()
    eng.add_rules(
        """
        is_vault(C) :- is_erc4626(C).
        candidate_invariant(C, "erc4626_share_solvency") :-
            is_erc4626(C), has_getter(C, "convertToAssets").
        """,
    )
    eng.add_fact("is_erc4626", ("Vault",))
    eng.add_fact("has_getter", ("Vault", "convertToAssets"))
    m = eng.run()
    assert m.contains("is_vault", ("Vault",))
    assert m.contains("candidate_invariant", ("Vault", "erc4626_share_solvency"))


def test_provenance_proof_tree() -> None:
    m = solve(
        """
        edge("a", "b").
        edge("b", "c").
        path(X, Y) :- edge(X, Y).
        path(X, Y) :- path(X, Z), edge(Z, Y).
        """,
        provenance=True,
    )
    proof = m.why("path", ("a", "c"))
    assert proof is not None
    # a→c is derived (not a base edge), via the recursive rule, from a→b & b→c.
    assert proof.rule is not None
    text = proof.explain()
    assert "path" in text
    assert "[via" in text
    # The base edges appear as [fact] leaves in the proof tree.
    assert text.count("[fact]") >= 2


def test_no_provenance_when_not_requested() -> None:
    m = solve("p(X) :- q(X). q(\"a\").")
    assert m.why("p", ("a",)) is None
    assert m.query("p") == [("a",)]


def test_query_is_deterministic() -> None:
    m = solve(
        """
        f("c"). f("a"). f("b").
        g(X) :- f(X).
        """,
    )
    assert m.query("g") == [("a",), ("b",), ("c",)]


def test_empty_predicate_query_returns_empty() -> None:
    m = solve('p("a").')
    assert m.query("does_not_exist") == []


# ── comparison builtins (#2010) ─────────────────────────────────────────────


def test_lt_le_comparison_filters() -> None:
    m = solve(
        """
        width("a", 128).
        width("b", 256).
        width("c", 64).
        narrow(X) :- width(X, W), lt(W, 256).
        """,
    )
    assert set(m.query("narrow")) == {("a",), ("c",)}


def test_two_variable_comparison() -> None:
    m = solve(
        """
        cast("f", 256, 128).
        cast("g", 64, 128).
        downcast(F) :- cast(F, From, To), gt(From, To).
        """,
    )
    assert m.query("downcast") == [("f",)]


def test_eq_and_ne_builtins() -> None:
    m = solve(
        """
        v("a", 1). v("b", 2). v("c", 1).
        is_one(X) :- v(X, N), eq(N, 1).
        not_one(X) :- v(X, N), ne(N, 1).
        """,
    )
    assert set(m.query("is_one")) == {("a",), ("c",)}
    assert m.query("not_one") == [("b",)]


def test_negated_builtin() -> None:
    m = solve(
        """
        w("a", 128). w("b", 256).
        wide(X) :- w(X, N), not lt(N, 256).
        """,
    )
    assert m.query("wide") == [("b",)]


def test_incomparable_operands_do_not_crash() -> None:
    # str vs int under `lt` → the ordering does not hold; no TypeError.
    m = solve(
        """
        x("a", "big"). x("b", 5).
        small(I) :- x(I, N), lt(N, 100).
        """,
    )
    assert m.query("small") == [("b",)]


def test_unsafe_comparison_variable_rejected() -> None:
    with pytest.raises(DatalogError, match="comparison variable"):
        parse_program("q(X) :- p(X), lt(X, Y).")


def test_comparison_wrong_arity_rejected() -> None:
    with pytest.raises(DatalogError, match="exactly 2 arguments"):
        parse_program("q(X) :- p(X), lt(X).")


def test_builtin_as_head_rejected() -> None:
    with pytest.raises(DatalogError, match="reserved comparison builtin"):
        parse_program("lt(X, Y) :- p(X), p(Y).")


def test_comparison_with_recursion() -> None:
    # builtins coexist with recursive rules (index alignment in semi-naive eval).
    m = solve(
        """
        edge("a", "b", 1).
        edge("b", "c", 1).
        edge("c", "d", 1).
        step(X, Y) :- edge(X, Y, W), le(W, 1).
        reach(X, Y) :- step(X, Y).
        reach(X, Y) :- reach(X, Z), step(Z, Y).
        """,
    )
    assert ("a", "d") in set(m.query("reach"))
