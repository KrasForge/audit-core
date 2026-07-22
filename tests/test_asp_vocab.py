"""One fact vocabulary for the ASP searches (#2072)."""

from __future__ import annotations

from audit_core.logic.asp_vocab import (
    AspFacts,
    add_economics,
    add_finding,
    link_finding_to_leaf,
    unify,
)


class TestAspFacts:
    def test_term_rendering(self):
        f = AspFacts()
        f.add("finding", "F-1")
        f.add("impact", "F-1", 3)
        assert 'finding("F-1").' in f.text()
        assert 'impact("F-1", 3).' in f.text()

    def test_predicates(self):
        f = AspFacts()
        add_finding(f, "a", impact=2, provides=["c1"], requires=["c0"])
        assert {"finding", "impact", "provides", "requires"} <= f.predicates()

    def test_string_escaping(self):
        f = AspFacts()
        f.add("finding", 'a"b')
        assert '\\"' in f.text()


class TestUnifiedVocabulary:
    def test_findings_economics_and_tree_in_one_base(self):
        findings = [
            {"id": "F1", "impact": 3, "provides": ["price-control"], "leaf": "L1"},
            {"id": "F2", "impact": 4, "requires": ["price-control"]},
        ]
        economics = {"F1": {"cost": 100, "profit": 5000, "detectability": 1}}
        tree = {
            "initial": ["eoa"],
            "leaves": [{"leaf": "L1", "achieves": "drain"}],
            "edges": [["drain", "L1"]],
        }
        facts = unify(findings, economics, tree)
        preds = facts.predicates()
        # All three sources' predicates coexist in one fact base — the point of
        # the unification.
        assert {"finding", "impact", "provides", "requires"} <= preds  # chain
        assert {"cost", "profit", "detectability"} <= preds            # economics
        assert {"leaf", "achieves", "subgoal", "initial"} <= preds      # attack tree
        assert "realizes" in preds                                      # the cross-link

    def test_realizes_links_finding_to_leaf(self):
        f = AspFacts()
        link_finding_to_leaf(f, "F1", "L1")
        assert 'realizes("F1", "L1").' in f.text()

    def test_economics_attached(self):
        f = AspFacts()
        add_economics(f, "F1", cost=10, profit=20, detectability=2)
        text = f.text()
        assert 'cost("F1", 10).' in text and 'profit("F1", 20).' in text

    def test_empty_unify(self):
        assert unify([]).text() == ""
