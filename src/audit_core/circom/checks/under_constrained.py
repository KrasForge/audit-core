"""Detector: a `<--` assignment no constraint ever binds.

`x <-- e` computes `x` in the witness generator and emits **no** R1CS row. That
is legitimate only when a later constraint pins `x` down — Num2Bits assigns each
bit with `<--` and then constrains it with `out[i] * (out[i] - 1) === 0`. When
no `===` / `<==` / `==>` in the template ever mentions `x`, the proof says
nothing about it: a prover running its own witness generator sets it to any
field element and every constraint still holds. This is the canonical ZK
soundness bug, and the shape #3705 calls `circom-unconstrained-assignment`.

Statement-scoped, the same as :func:`_common.constrains`, so the check errs
towards silence: any constraint statement that mentions the signal counts as
binding it, even one that binds it only partially. Claiming a signal is free
because a dataflow subtlety was missed costs an auditor more than the finding
is worth, and circomspect's `CS0017` is the dataflow-precise version of this
pass when its binary is installed. (#3705)

Only a signal **declared in the same template** is read. A `<--` into a
subcomponent's input (`c.in <-- x`) is an under-constraint too, but whether it
is bound depends on that subcomponent's body, which this pass does not follow;
saying nothing there is the honest answer.
"""

from __future__ import annotations

from audit_core.circom.checks import _common
from audit_core.circom.detectors import DetectorContext, register
from audit_core.circom.findings import Finding

_CATEGORY = "under-constrained"


class UnderConstrained:
    id = "circom.under-constrained"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for tmpl in ctx.circuit.templates:
            declared = {s.name for s in tmpl.signals}
            if not declared:
                continue
            seen: set[str] = set()
            for target, _expr, off in _common.witness_assignments(tmpl.body):
                name = _common.base_name(target)
                if name not in declared or name in seen:
                    continue
                seen.add(name)
                if _common.constrains(tmpl.body, name):
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"template '{tmpl.name}' assigns the signal `{name}` "
                        f"with `<--` but no constraint (`===` / `<==`) in the "
                        f"template mentions it, so a prover supplying its own "
                        f"witness can set it to any field element. Constrain "
                        f"it, or assign it with `<==` if the expression is "
                        f"quadratic"
                    ),
                    file=tmpl.file,
                    line=_common.line_in_template(tmpl, off),
                    context=tmpl.name,
                ))
        return findings


DETECTOR = UnderConstrained()
register(DETECTOR)
