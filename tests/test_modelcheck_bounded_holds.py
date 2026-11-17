"""A bounded checker's `holds` must say it is bounded, all the way downstream.

`quint verify` explores only `--max-steps` steps, so its pass is "no violation
within N steps". The result, the artefact summary, the rendered headline and
the p5 seed all used to present it as a bare `holds`, which reads as proven.
"""

from __future__ import annotations

from audit_core.modelcheck.driver import DEFAULT_MAX_STEPS, ModelCheckResult
from audit_core.modelcheck.invariant_mining import verified_seeds
from audit_core.modelcheck.model_check import _summarise
from audit_core.render import _bounded_holds_note


def _bounded(name: str = "solvent") -> ModelCheckResult:
    return ModelCheckResult("quint", "holds", name, max_steps=DEFAULT_MAX_STEPS)


def test_bounded_holds_is_marked_on_the_result() -> None:
    d = _bounded().to_dict()
    assert d["status"] == "holds"
    assert d["bounded"] is True and d["maxSteps"] == DEFAULT_MAX_STEPS


def test_unbounded_and_non_holds_results_carry_no_bound() -> None:
    assert "bounded" not in ModelCheckResult("tlc", "holds", "x").to_dict()
    violated = ModelCheckResult("quint", "violated", "x", max_steps=10)
    assert not violated.bounded and "bounded" not in violated.to_dict()


def test_summary_breaks_out_bounded_holds() -> None:
    s = _summarise([_bounded("a"), ModelCheckResult("tlc", "holds", "b"),
                    ModelCheckResult("quint", "violated", "c")])
    assert (s["holds"], s["holdsBounded"], s["maxSteps"]) == (2, 1, DEFAULT_MAX_STEPS)
    assert s["unaccounted"] == 0


def test_headline_says_bounded_not_proven() -> None:
    note = _bounded_holds_note({"holdsBounded": 3, "maxSteps": 10})
    assert note == " (3 bounded to 10 steps, not proven)"
    assert _bounded_holds_note({"holds": 2}) == ""


def test_p5_seed_carries_the_bound() -> None:
    (seed,) = verified_seeds([_bounded()])
    assert seed["verified"] is True
    assert seed["bounded"] is True and seed["maxSteps"] == DEFAULT_MAX_STEPS
    (plain,) = verified_seeds([ModelCheckResult("tlc", "holds", "x")])
    assert "bounded" not in plain
