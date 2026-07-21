"""Tests for the shared why-provenance helpers (#1989)."""

from __future__ import annotations

from audit_core.logic import solve
from audit_core.logic.provenance import explain, format_fact, leaf_facts, proof_tree


def _model():
    return solve(
        """
        edge("a", "b").
        edge("b", "c").
        path(X, Y) :- edge(X, Y).
        path(X, Y) :- path(X, Z), edge(Z, Y).
        """,
        provenance=True,
    )


def test_format_fact_quotes_strings_not_numbers() -> None:
    assert format_fact("f", ("a", 9)) == 'f("a", 9)'


def test_leaf_facts_are_the_base_facts() -> None:
    m = _model()
    proof = m.why("path", ("a", "c"))
    leaves = leaf_facts(proof)
    # a→c derives from the base edges a→b and b→c.
    assert leaves == ['edge("a", "b")', 'edge("b", "c")']


def test_leaf_facts_none_is_empty() -> None:
    assert leaf_facts(None) == []


def test_proof_tree_is_serialisable_nested_dict() -> None:
    import json

    m = _model()
    tree = proof_tree(m.why("path", ("a", "c")))
    assert tree is not None
    assert tree["fact"] == 'path("a", "c")'
    assert tree["rule"] is not None
    assert isinstance(tree["premises"], list)
    # Round-trips through JSON (it is the serialisable provenance view).
    assert json.loads(json.dumps(tree))["fact"] == 'path("a", "c")'


def test_proof_tree_base_fact_has_no_rule() -> None:
    m = _model()
    tree = proof_tree(m.why("path", ("a", "b")))
    assert tree is not None
    # a→b is itself a base edge fact: derived via the `path :- edge` rule from one
    # base premise whose own rule is None.
    assert tree["premises"][0]["rule"] is None


def test_proof_tree_none_is_none() -> None:
    assert proof_tree(None) is None


def test_explain_is_multiline_proof() -> None:
    m = _model()
    text = explain(m.why("path", ("a", "c")))
    assert "path" in text
    assert "[via" in text
    assert "[fact]" in text


def test_explain_none_is_empty() -> None:
    assert explain(None) == ""


def test_consumers_use_the_shared_helper() -> None:
    # The three consumers surface provenance through the same helper (#1989).
    from audit_core.phases.p3_automated_triage import correlation_rules, taint_datalog
    from audit_core.phases.p5_dynamic_analysis import invariant_derivation

    assert invariant_derivation.leaf_facts is leaf_facts
    assert correlation_rules.leaf_facts is leaf_facts
    assert taint_datalog.leaf_facts is leaf_facts
