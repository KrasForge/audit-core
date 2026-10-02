"""Detector: a division whose divisor nothing constrains to be non-zero.

Circom cannot divide inside a constraint, so a quotient is computed in the
witness generator (`q <-- a / b`) and then bound by a multiplication
(`q * b === a`). That binding is sound only while `b != 0`: at `b = 0` it
collapses to `0 === a`, and `q` is free. A prover who can drive the divisor to
zero chooses the quotient. The shape #3705 calls `circom-unconstrained-division`.

Fires only when all of these hold, so the documented safe idioms stay quiet:

* the divisor mentions a **signal** of the template — a literal or a template
  parameter is fixed at compile time and cannot be steered by a prover;
* the quotient **is** constrained somewhere. A quotient nothing binds is the
  unconstrained-assignment shape, and reporting it twice would double-count one
  bug;
* the witness expression does not branch on the divisor being zero. circomlib's
  `IsZero` computes `inv <-- in != 0 ? 1/in : 0` and then constrains the
  zero case explicitly (`in * out === 0`) — the quotient is *meant* to be free
  at zero there;
* no constraint establishes the divisor as non-zero: an inverse constraint
  (`b * binv === 1`) or the divisor wired into an `IsZero` / `IsEqual`
  component.

circomspect's `CS0015` is the dataflow-precise version of this pass. (#3705)
"""

from __future__ import annotations

import re

from audit_core.circom.checks import _common
from audit_core.circom.detectors import DetectorContext, register
from audit_core.circom.findings import Finding

_CATEGORY = "unconstrained-division"

#: The divisor operand of a `/`: a parenthesised group, or a name with optional
#: indexing. `//` is not Circom syntax and the source is comment-blanked, so a
#: lone `/` here is always division.
_DIV_RE = re.compile(r"/\s*(\(|[A-Za-z_]\w*(?:\s*\[[^\]]*\])*)")

#: A constraint that pins an expression to the literal 1 — the inverse
#: constraint `b * binv === 1` that proves `b` non-zero.
_EQ_ONE_RE = re.compile(r"(?:===|<==)\s*1\s*$|^\s*1\s*(?:===|==>)")

#: Components whose input being wired from the divisor is a zero test.
_ZERO_TESTS = frozenset({"IsZero", "IsEqual"})


def _paren_group(text: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "(":
            depth += 1
        elif text[i] == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return text[open_idx + 1:]


def _divisors(expr: str) -> list[str]:
    out: list[str] = []
    for m in _DIV_RE.finditer(expr):
        if m.group(1) == "(":
            out.append(_paren_group(expr, m.start(1)))
        else:
            out.append(m.group(1))
    return out


def _guarded_by_zero_branch(expr: str, divisor_signals: set[str]) -> bool:
    """Whether the witness expression branches on the divisor before dividing."""
    cond, sep, _rest = expr.partition("?")
    return bool(sep) and bool(_common.mentions(cond, divisor_signals)) and "0" in cond


def _proven_non_zero(body: str, name: str, types: dict[str, str]) -> bool:
    for _off, stmt in _common.statements(body):
        if _common.CONSTRAINT_RE.search(stmt) and _common.mentions(stmt, [name]) \
                and _EQ_ONE_RE.search(stmt):
            return True
    for comp, source, _off in _common.component_inputs(body):
        if types.get(comp) in _ZERO_TESTS and _common.mentions(source, [name]):
            return True
    return False


class UnconstrainedDivision:
    id = "circom.unconstrained-division"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for tmpl in ctx.circuit.templates:
            declared = {s.name for s in tmpl.signals}
            if not declared:
                continue
            types = _common.component_types(tmpl.body)
            for target, expr, off in _common.witness_assignments(tmpl.body):
                quotient = _common.base_name(target)
                if quotient not in declared:
                    continue
                if not _common.constrains(tmpl.body, quotient):
                    continue  # the unconstrained-assignment shape owns this
                for divisor in _divisors(expr):
                    sigs = _common.mentions(divisor, declared)
                    if not sigs or _guarded_by_zero_branch(expr, sigs):
                        continue
                    unproven = sorted(
                        s for s in sigs
                        if not _proven_non_zero(tmpl.body, s, types))
                    if not unproven:
                        continue
                    named = ", ".join(f"`{s}`" for s in unproven)
                    findings.append(Finding(
                        detector=self.id,
                        category=self.category,
                        severity="high",
                        confidence=0.5,
                        message=(
                            f"template '{tmpl.name}' computes `{quotient}` by "
                            f"dividing by `{divisor.strip()}`, but nothing "
                            f"constrains {named} to be non-zero; at a zero "
                            f"divisor the binding constraint degenerates and "
                            f"the prover chooses `{quotient}`. Constrain the "
                            f"divisor non-zero (an inverse `d * dinv === 1`, "
                            f"or `IsZero` with its output pinned)"
                        ),
                        file=tmpl.file,
                        line=_common.line_in_template(tmpl, off),
                        context=tmpl.name,
                    ))
                    break  # one finding per assignment
        return findings


DETECTOR = UnconstrainedDivision()
register(DETECTOR)
