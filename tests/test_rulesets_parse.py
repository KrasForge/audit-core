"""Every shipped ruleset parses, with safe rules and stratifiable negation.

The engine finds this out when it loads the rules, which is in the middle of an audit.
"""

from pathlib import Path

import pytest

from audit_core.logic import rules
from audit_core.logic.datalog import parse_program

RULESETS = sorted(p.stem for p in Path(rules.__file__).parent.glob("*.dl"))


@pytest.mark.parametrize("name", RULESETS)
def test_ruleset_parses(name):
    _facts, derived = parse_program(rules.load(name))
    assert derived
