"""Model as intended-policy oracle for the p4 spec-conformance lane (#2086).

The ``spec-conformance-reviewer`` chases the hardest bug class — code that is
internally consistent but implements the *wrong* policy (reward on the wrong
basis, loss to the wrong party). That hunt needs a **machine-checkable ground
truth**: the intended-behavior model. This compares the model's outcome for a
scenario against the implementation's observed outcome and reports each
divergence — the exact field where the code's policy departs from the intended
one — so a "wrong-policy" finding is backed by a concrete expected-vs-actual, not
just a reviewer's hunch.
"""

# Not connected yet: no command or tool reaches this module.

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Divergence:
    """One field where the implementation's outcome departs from the model's."""

    scenario: str
    field: str
    expected: object
    actual: object

    def to_dict(self) -> dict:
        return {
            "scenario": self.scenario,
            "field": self.field,
            "expected": self.expected,
            "actual": self.actual,
        }


def check_conformance(
    model_outcomes: dict[str, dict],
    impl_outcomes: dict[str, dict],
) -> list[Divergence]:
    """Every field where *impl* diverges from the intended *model* per scenario.

    Scenarios present in both are compared field-by-field over the union of their
    keys; a missing field on either side counts as a divergence (the policy is
    incompletely or extra-specified). Scenarios only one side ran are skipped —
    there is no ground truth to compare.
    """
    divergences: list[Divergence] = []
    for scenario in sorted(model_outcomes.keys() & impl_outcomes.keys()):
        expected = model_outcomes[scenario]
        actual = impl_outcomes[scenario]
        for field in sorted(set(expected) | set(actual)):
            ev = expected.get(field, "<missing>")
            av = actual.get(field, "<missing>")
            if ev != av:
                divergences.append(Divergence(scenario, field, ev, av))
    return divergences


def conforms(model_outcomes: dict[str, dict], impl_outcomes: dict[str, dict]) -> bool:
    """Whether the implementation matches the intended policy on every shared scenario."""
    return not check_conformance(model_outcomes, impl_outcomes)


def divergences_by_scenario(divergences: list[Divergence]) -> dict[str, list[Divergence]]:
    """Group divergences by scenario for a per-scenario conformance report."""
    out: dict[str, list[Divergence]] = {}
    for d in divergences:
        out.setdefault(d.scenario, []).append(d)
    return out
