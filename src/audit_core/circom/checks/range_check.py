"""Detector: a value reaches a comparator or bit decomposition with no width bound.

circomlib's `LessThan(n)` and its siblings are correct only for inputs that
already fit in `n` bits; they do not check that themselves, and say so. A
prover-chosen input above `2^n` wraps through the field and the comparison
decides the wrong way — the "age < 18" circuit that accepts `p - 1`. Likewise
`Num2Bits(n)` for `n >= 254` exceeds the BN254 field, so two bit strings decode
to the same element unless an `AliasCheck` pins the canonical one. The shape
#3705 calls `circom-missing-range-check`.

Two sub-cases, both precise rather than broad:

* **Comparator input.** Read only in the **entry template** (`component main`),
  and only for its own `signal input`s. A library template's inputs carry a
  documented precondition the *caller* owes — circomlib's `LessEqThan` wires its
  inputs straight into `LessThan` and is correct to — so flagging inside every
  template would put a finding on the primitives themselves. The entry template
  has no caller: its inputs come from the prover, so an unbounded one reaching a
  comparator there is the bug. Bounded means wired into a `Num2Bits`-family or
  `*Range*` component, or constrained boolean (`x * (x - 1) === 0`).
* **Non-strict wide decomposition.** `Num2Bits(254)` (or wider, as a literal) in
  a template that does not also instantiate `AliasCheck` / `CompConstant` —
  which is exactly how circomlib's `Num2Bits_strict` makes the same call safe.

circomspect's `CS0014` / `CS0010` are the dataflow versions of the two. (#3705)
"""

from __future__ import annotations

import re

from audit_core.circom.checks import _common
from audit_core.circom.detectors import DetectorContext, register
from audit_core.circom.findings import Finding

_CATEGORY = "range-check-missing"

_COMPARATORS = frozenset({"LessThan", "LessEqThan", "GreaterThan", "GreaterEqThan"})

#: The BN254 scalar field is just under 2^254, so a 254-bit decomposition can
#: represent values past the modulus — the aliasing `Num2Bits_strict` exists for.
_ALIAS_WIDTH = 254

_WIDE_N2B_RE = re.compile(r"\bNum2Bits\s*\(\s*(\d+)\s*\)")
_ALIAS_GUARDS_RE = re.compile(r"\b(?:AliasCheck|CompConstant)\s*\(")


def _is_range_component(template: str) -> bool:
    return template.startswith("Num2Bits") or "range" in template.lower()


def _boolean_constrained(body: str, name: str) -> bool:
    n = re.escape(name)
    pat = re.compile(
        rf"\b{n}\b\s*\*\s*\(\s*(?:\b{n}\b\s*-\s*1|1\s*-\s*\b{n}\b)\s*\)")
    return any(_common.CONSTRAINT_RE.search(stmt) and pat.search(stmt)
               for _off, stmt in _common.statements(body))


class RangeCheckMissing:
    id = "circom.range-check-missing"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        return self._comparator_inputs(ctx) + self._wide_decompositions(ctx)

    def _comparator_inputs(self, ctx: DetectorContext) -> list[Finding]:
        main = ctx.circuit.main
        if main is None:
            return []
        tmpl = ctx.circuit.template_named(main.template)
        if tmpl is None:
            return []  # entry template not in the analysed set; say nothing
        inputs = {s.name for s in tmpl.inputs}
        if not inputs:
            return []
        types = _common.component_types(tmpl.body)
        wirings = _common.component_inputs(tmpl.body)
        bounded = {
            s
            for comp, source, _off in wirings
            if _is_range_component(types.get(comp, ""))
            for s in _common.mentions(source, inputs)
        }
        bounded |= {s for s in inputs if _boolean_constrained(tmpl.body, s)}

        findings: list[Finding] = []
        reported: set[str] = set()
        for comp, source, off in wirings:
            kind = types.get(comp, "")
            if kind not in _COMPARATORS:
                continue
            for name in sorted(_common.mentions(source, inputs) - bounded - reported):
                reported.add(name)
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"the entry template '{tmpl.name}' wires its input "
                        f"`{name}` into `{kind}` (component `{comp}`) with no "
                        f"bit-width bound; `{kind}(n)` is only correct for "
                        f"n-bit inputs, so a prover-chosen value past 2^n wraps "
                        f"through the field and the comparison decides the "
                        f"wrong way. Range-check it first (`Num2Bits(n)`)"
                    ),
                    file=tmpl.file,
                    line=_common.line_in_template(tmpl, off),
                    context=tmpl.name,
                ))
        return findings

    def _wide_decompositions(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for tmpl in ctx.circuit.templates:
            if _ALIAS_GUARDS_RE.search(tmpl.body):
                continue
            for m in _WIDE_N2B_RE.finditer(tmpl.body):
                width = int(m.group(1))
                if width < _ALIAS_WIDTH:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="high",
                    confidence=0.6,
                    message=(
                        f"template '{tmpl.name}' decomposes into "
                        f"`Num2Bits({width})` with no `AliasCheck`; {width} "
                        f"bits exceed the BN254 field, so two bit strings "
                        f"decode to the same element. Use `Num2Bits_strict` "
                        f"or pin the canonical encoding with `AliasCheck`"
                    ),
                    file=tmpl.file,
                    line=_common.line_in_template(tmpl, m.start()),
                    context=tmpl.name,
                ))
        return findings


DETECTOR = RangeCheckMissing()
register(DETECTOR)
