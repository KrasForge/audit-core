"""Negative-space rules as a first-class declarative family (#2071).

Absence checks — a missing staleness check, a missing pause gate, a stuck value,
an uninitialized read — are scattered as ad-hoc heuristics across detectors, yet
absence is exactly what declarative negation-as-failure expresses cleanly ("no
rule fires ⇒ the mechanism is missing"). This is the coherent, provenance-carrying
home for that bug class: a generic driver over the grown ``negative_space.dl``
family, driven by facts a producer (#2055) extracts from real relations rather
than regex.
"""

from __future__ import annotations

from dataclasses import dataclass

from audit_core.logic import Datalog
from audit_core.logic.datalog import Const
from audit_core.logic.provenance import leaf_facts
from audit_core.logic.rules import load as load_ruleset

RULESET = "negative_space"

# Derived defect predicate → (kind, human message). Each is an "absence of a
# required mechanism" conclusion.
_FAMILY: dict[str, tuple[str, str]] = {
    "sink_no_drain": ("stuck-value", "value credited to this node has no drain, so funds can get stuck"),
    "lock_never_cleared": ("permanent-lock", "this lock is set but never cleared, a permanent freeze"),
    # "state variable", not "mapping": the subject of both rules is any
    # non-constant state variable the producer fed in, and calling a
    # `uint256 public mapCounter` "this mapping" makes a reader think the
    # mapping-family rule fired and go looking for a key that does not exist.
    # The prose was wrong even where the rule was right. (#3704)
    "write_only_mapping": ("dead-write", "this state variable is written but never read, a dead write / mis-key"),
    "read_never_written": ("uninitialized-read", "this state variable is read but never written, an uninitialized / mis-keyed read"),
    "unguarded_sink": ("unguarded-sink", "this sensitive sink has no dominating guard"),
    "oracle_no_staleness": ("missing-staleness-check", "this oracle read has no staleness/round check"),
    "unpausable_mutation": ("missing-pause-coverage", "this state-mutating entry has no pause gate"),
}


@dataclass(frozen=True, slots=True)
class NegativeSpaceDefect:
    """An absent-mechanism defect, with the facts that (failed to) fire."""

    kind: str
    subject: str
    message: str
    because: tuple[str, ...]

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "subject": self.subject,
            "message": self.message,
            "because": list(self.because),
        }


def family_predicates() -> list[str]:
    """The derived defect predicates in the family."""
    return sorted(_FAMILY)


def family_kinds() -> dict[str, str]:
    """Derived predicate to the defect kind it surfaces.

    A producer needs the whole mapping, not only the predicate names, to emit a
    row per rule *including the rules that derived nothing*. Reporting only the
    rules that fired makes "this shape was checked and is absent" and "this rule
    never ran" the same artefact. (#3367)
    """
    return {pred: kind for pred, (kind, _message) in _FAMILY.items()}


def run_family(facts: dict[str, list[tuple[Const, ...]]]) -> list[NegativeSpaceDefect]:
    """Run the whole negative-space family over *facts* and collect the defects."""
    engine = Datalog().add_rules(load_ruleset(RULESET))
    for pred, rows in facts.items():
        engine.add_facts(pred, list(rows))
    model = engine.run(provenance=True)

    defects: list[NegativeSpaceDefect] = []
    for pred, (kind, message) in _FAMILY.items():
        for row in model.query(pred):
            why = leaf_facts(model.why(pred, row))
            subject = str(row[0]) if row else ""
            defects.append(NegativeSpaceDefect(kind, subject, message, tuple(why)))
    defects.sort(key=lambda d: (d.kind, d.subject))
    return defects
