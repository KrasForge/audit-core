"""Find mistakes in a Datalog ruleset before it runs.

A misspelled predicate is not an error to the engine. The rule derives nothing, and an
empty result looks the same as a clean target. So each ruleset names what it reads and what
it answers, in two comment lines::

    // inputs: edge/2, node/1
    // outputs: reachable, diamond

The linter compares the rules with those lines.
"""

from __future__ import annotations

import re

from audit_core.logic.datalog import DatalogError, parse_program

_BUILTINS = frozenset({"lt", "le", "gt", "ge", "eq", "ne"})
_LINE_RE = re.compile(r"^//\s*(inputs|outputs):(.*)$", re.M)


def declared(text: str) -> tuple[dict[str, int], set[str]] | None:
    """The inputs with their arity, and the outputs, or None when a line is missing."""
    lines: dict[str, list[str]] = {}
    for kind, names in _LINE_RE.findall(text):
        lines.setdefault(kind, []).extend(n.strip() for n in names.split(",") if n.strip())
    if set(lines) != {"inputs", "outputs"}:
        return None
    inputs = {name: int(arity or 0)
              for name, _, arity in (item.partition("/") for item in lines["inputs"])}
    return inputs, set(lines["outputs"])


def lint_datalog(text: str) -> list[str]:
    """Every mistake in a ruleset, as a sentence. Empty when there is none."""
    try:
        atoms, rules = parse_program(text)
    except DatalogError as exc:
        # An unsafe rule and a negation that cannot be stratified end here too.
        return [str(exc)]
    names = declared(text)
    if names is None:
        return ["the `// inputs:` or `// outputs:` line is missing"]
    inputs, outputs = names

    heads = {rule.head.pred for rule in rules} | {atom.pred for atom in atoms}
    bodies = {lit.atom.pred for rule in rules for lit in rule.body} - _BUILTINS
    issues = [f"{name} is used in a rule, but no rule derives it and it is not an input"
              for name in sorted(bodies - heads - set(inputs))]
    issues += [f"{name} is an input that no rule uses" for name in sorted(set(inputs) - bodies)]
    issues += [f"{name} is an output that no rule derives" for name in sorted(outputs - heads)]
    issues += [f"{name} is derived, but no rule uses it and it is not an output"
               for name in sorted(heads - bodies - outputs)]

    arity = dict(inputs)
    uses = [*atoms, *(rule.head for rule in rules),
            *(lit.atom for rule in rules for lit in rule.body)]
    for atom in uses:
        if atom.pred not in _BUILTINS and arity.setdefault(atom.pred, len(atom.args)) != len(
                atom.args):
            issues.append(f"{atom.pred} is used with {len(atom.args)} arguments and with "
                          f"{arity[atom.pred]}")
    return list(dict.fromkeys(issues))
