"""Detector: `assert()` standing in for a constraint.

`assert()` in Circom is evaluated by the **witness generator**, not by the
constraint system: it emits no R1CS row. An honest prover running the generated
JS/WASM witness calculator will trip it, and a dishonest one supplying a witness
by other means never runs that code at all. So a condition enforced only by an
assert does not hold in the proof, and the verifier accepts a witness violating
it.

Verified against circomspect 0.9.0: it has no pass for this. Its analysis set is
`bitwise_complement, bn254_specific_circuit, constant_conditional,
definition_complexity, field_arithmetic, field_comparisons,
nonstrict_binary_conversion, side_effect_analysis, signal_assignments,
taint_analysis, unconstrained_division, unconstrained_less_than,
under_constrained_signals, unused_output_signal` — an assert over a signal draws
only `CS0003` (field-element comparison), which says something else entirely.
This is the one shape from the proposed source-level pass that the wrapped
linter does not already cover. (#3706)

Fires only when the asserted expression mentions a **signal**: `assert()` over
template *parameters* is a compile-time guard on instantiation (`assert(n < 254)`
in a bit-width template) and is completely legitimate — flagging it would put a
finding on nearly every circomlib-style template.
"""

from __future__ import annotations

import re

from audit_core.circom.checks import _common
from audit_core.circom.detectors import DetectorContext, register
from audit_core.circom.findings import Finding

_CATEGORY = "assert-not-constraint"

_ASSERT_RE = re.compile(r"\bassert\s*\(")


def _arg_span(body: str, open_paren: int) -> tuple[str, int]:
    """The text inside the `assert(` whose `(` is at *open_paren*, and its end."""
    depth = 0
    for i in range(open_paren, len(body)):
        if body[i] == "(":
            depth += 1
        elif body[i] == ")":
            depth -= 1
            if depth == 0:
                return body[open_paren + 1:i], i
    return body[open_paren + 1:], len(body)


class AssertNotConstraint:
    id = "circom.assert-not-constraint"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for tmpl in ctx.circuit.templates:
            signal_names = {s.name for s in tmpl.signals}
            if not signal_names:
                continue
            for m in _ASSERT_RE.finditer(tmpl.body):
                arg, _end = _arg_span(tmpl.body, m.end() - 1)
                mentioned = sorted(
                    n for n in signal_names if re.search(rf"\b{re.escape(n)}\b", arg))
                if not mentioned:
                    # A parameter-only assert is an instantiation guard, not a
                    # missing constraint.
                    continue
                named = ", ".join(f"`{n}`" for n in mentioned)
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"template '{tmpl.name}' asserts over the signal(s) "
                        f"{named}; assert() runs in the witness generator and "
                        f"emits no constraint, so a prover supplying its own "
                        f"witness is not bound by it. Restate the check as a "
                        f"constraint (`===` / `<==`)"
                    ),
                    file=tmpl.file,
                    line=_common.line_in_template(tmpl, m.start()),
                    context=tmpl.name,
                ))
        return findings


DETECTOR = AssertNotConstraint()
register(DETECTOR)
