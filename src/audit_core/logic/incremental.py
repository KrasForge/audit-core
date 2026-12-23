"""Incremental / differential evaluation of the logic layer for re-audit (#2077).

``review_diff`` and ``reaudit_delta`` care about *what changed*, but the Datalog
layer recomputes from scratch. This is the logic-layer sibling of the salsa/AST
incremental engine (#2057): given a base fact set and a **delta** (facts added or
removed on a diff), report only the derived tuples that changed — and skip the
recomputation entirely when the changed predicates feed no rule.

The short-circuit is the real win: if a diff only touches predicates that appear
in no rule body, the derived outputs cannot change, so the differential engine
returns an empty delta without evaluating. Otherwise it recomputes and diffs — a
sound, provenance-preserving differential over the pure-Python engine (a full
semi-naive incremental engine is the native/Soufflé optimisation later).
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic.datalog import Const, parse_program
from audit_core.logic.souffle import solve_datalog

_BUILTINS = frozenset({"lt", "le", "gt", "ge", "eq", "ne"})


@dataclass(frozen=True, slots=True)
class Delta:
    """The change in derived tuples per output predicate."""

    added: dict[str, set[tuple[Const, ...]]]
    removed: dict[str, set[tuple[Const, ...]]]

    @property
    def is_empty(self) -> bool:
        return not any(self.added.values()) and not any(self.removed.values())

    def to_dict(self) -> dict:
        return {
            "added": {p: sorted(map(list, rows)) for p, rows in self.added.items() if rows},
            "removed": {p: sorted(map(list, rows)) for p, rows in self.removed.items() if rows},
        }


class DifferentialDatalog:
    """A ruleset that evaluates a fact *delta* against a base, recomputing minimally."""

    def __init__(self, rules_text: str) -> None:
        self.rules_text = rules_text
        _, rules = parse_program(rules_text)
        self.body_preds: set[str] = {
            lit.atom.pred for r in rules for lit in r.body
        } - _BUILTINS

    def _merge(
        self,
        base: dict[str, list[tuple[Const, ...]]],
        added: dict[str, list[tuple[Const, ...]]],
        removed: dict[str, list[tuple[Const, ...]]],
    ) -> dict[str, list[tuple[Const, ...]]]:
        out: dict[str, set[tuple[Const, ...]]] = {p: set(rows) for p, rows in base.items()}
        for p, rows in added.items():
            out.setdefault(p, set()).update(rows)
        for p, rows in removed.items():
            out.setdefault(p, set()).difference_update(rows)
        return {p: sorted(rows) for p, rows in out.items()}

    def evaluate(
        self,
        base_facts: dict[str, list[tuple[Const, ...]]],
        added: dict[str, list[tuple[Const, ...]]] | None,
        removed: dict[str, list[tuple[Const, ...]]] | None,
        outputs: list[str],
    ) -> Delta:
        """Return the derived-tuple delta for *outputs* under the fact change.

        Short-circuits (no evaluation) when the changed predicates feed no rule.
        """
        added = added or {}
        removed = removed or {}
        changed = set(added) | set(removed)
        empty: dict[str, set] = {p: set() for p in outputs}
        if changed.isdisjoint(self.body_preds):
            return Delta(dict(empty), dict(empty))

        before = solve_datalog(self.rules_text, base_facts, outputs, backend="python")
        after_facts = self._merge(base_facts, added, removed)
        after = solve_datalog(self.rules_text, after_facts, outputs, backend="python")

        add_delta: dict[str, set[tuple[Const, ...]]] = {}
        rem_delta: dict[str, set[tuple[Const, ...]]] = {}
        for out in outputs:
            b = before.get(out, set())
            a = after.get(out, set())
            add_delta[out] = a - b
            rem_delta[out] = b - a
        return Delta(add_delta, rem_delta)

    def touches_rules(self, changed_preds: set[str]) -> bool:
        """Whether a set of changed predicates feeds any rule (i.e. can affect outputs)."""
        return not changed_preds.isdisjoint(self.body_preds)
