"""Detector: unchecked / unbounded arithmetic.

Aiken's ``Int`` is arbitrary-precision -- it cannot silently wrap the way a
fixed-width ``u64`` can -- but that is not the same as "safe": a datum or
redeemer field is attacker-supplied, and a bare ``a - b`` on an amount-like
pair with no preceding bound (``expect b <= a`` or similar) can still drive a
negative quantity into a ``Value``/accounting field, fail unpredictably deep in
unrelated logic, or (worse) be silently accepted where only a non-negative
quantity was assumed. This is a standalone Aiken-flavoured scanner (the pack
does not reuse the rust_wasm ``overflow`` module): amount-like operand names
paired with a bare arithmetic operator and no visible guard on the same
operands nearby.
"""

from __future__ import annotations

import re

from audit_core.cardano.checks import _common
from audit_core.cardano.detectors import DetectorContext, register
from audit_core.cardano.findings import Finding

_CATEGORY = "arithmetic-overflow"

_ARITH = re.compile(r"[A-Za-z0-9_.\)\]]\s*([+\-*])\s*[A-Za-z0-9_.\(]")
# A guard nearby: expect/if with a comparison, or an explicit non-negative
# check -- the Aiken idiom for "prove this subtraction cannot go negative"
# ahead of doing it.
_GUARDED = re.compile(
    r"\bexpect\b[^\n]*(?:<=|>=|<|>)"
    r"|\bif\b[^\n{]*(?:<=|>=|<|>)"
    r"|>=\s*0\b",
)


def _is_noise(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith("//")


class ArithmeticOverflow:
    id = "cardano.arithmetic-overflow"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for fn in _common.functions(ctx):
            if _GUARDED.search(fn.body):
                continue
            for i, raw in enumerate(fn.body.splitlines()):
                if _is_noise(raw):
                    continue
                code = _common.strip_literals(raw)
                if not _common.AMOUNT_HINT.search(code):
                    continue
                m = _ARITH.search(code)
                if not m:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.4,
                    message=(
                        f"'{fn.name}' applies unguarded '{m.group(1)}' to an "
                        f"amount-like value with no bound/sign check nearby"
                    ),
                    file=fn.file,
                    line=fn.line + i,
                    context=_common.context_label(fn),
                ))
                break
        return findings


DETECTOR = ArithmeticOverflow()
register(DETECTOR)
