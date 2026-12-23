"""Mistakes in a Datalog ruleset, found before it runs."""

import re
from pathlib import Path
from unittest.mock import patch

import pytest

from audit_core.logic import rules
from audit_core.logic.lint import declared, lint_datalog
from audit_core.phases.p0_scoping import rule_equivalence
from audit_core.render import _render_rule_equivalence

GOOD = """// inputs: edge/2
// outputs: reach
reach(A, B) :- edge(A, B).
reach(A, C) :- edge(A, B), reach(B, C).
"""


@pytest.mark.parametrize(("old", "new", "issue"), [
    ("", "", None),
    ("edge(A, B).", "egde(A, B).", "egde is used in a rule, but no rule derives it"),
    ("reach(A, B) :- edge(A, B).", "reech(A, B) :- edge(A, B).", "reech is derived, but no rule"),
    ("edge/2", "edge/2, node/1", "node is an input that no rule uses"),
    ("outputs: reach", "outputs: reach, loop", "loop is an output that no rule derives"),
    ("edge(A, B).", "edge(A, B, _).", "edge is used with 3 arguments and with 2"),
    ("reach(A, B) :- edge(A, B).", "reach(A, Z) :- edge(A, B).", "Z"),
    ("// inputs: edge/2\n", "", "line is missing"),
])
def test_lint(old, new, issue):
    issues = lint_datalog(GOOD.replace(old, new, 1))
    assert any(issue in i for i in issues) if issue else issues == []


@pytest.mark.parametrize("name", rules.names())
def test_every_shipped_ruleset_is_clean(name):
    assert lint_datalog(rules.load(name)) == []


@pytest.mark.parametrize("name", rules.names())
def test_every_declared_input_and_output_is_named_in_the_code(name):
    """The lines could be wrong together with the rules, so the code has the last word."""
    source = "\n".join(p.read_text(encoding="utf-8")
                       for p in Path(rules.__file__).parents[2].rglob("*.py"))
    named = set(re.findall(r"""["'](\w+)["']""", source))
    inputs, outputs = declared(rules.load(name))
    assert {*inputs, *outputs} <= named


def test_a_mistake_reaches_the_report():
    broken = GOOD.replace("edge(A, B).", "egde(A, B).", 1)
    with patch.object(rule_equivalence, "all_ruleset_names", lambda: ["graph"]), \
            patch.object(rule_equivalence, "load_ruleset", lambda _n: broken):
        report = rule_equivalence.run_rule_equivalence(rulesets=()).to_dict()
    assert report["ruleIssues"][0].startswith("graph: egde is used")
    assert "derives nothing" in report["notes"]
    assert "graph: egde" in _render_rule_equivalence(report)
