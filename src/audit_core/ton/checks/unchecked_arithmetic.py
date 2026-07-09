"""Detector: unchecked integer arithmetic.

The TVM traps on raw 257-bit word-width overflow, but that is no guarantee an
amount-like computation is *logically* correct: fee/share math done with plain
``+``/``-``/``*`` instead of the stdlib's scaled ``muldiv``/``muldivr``/
``muldivc`` (or an explicit range guard) can still round, truncate on a
narrower store, or produce a wrong result that the VM has no way to catch.
This is a TON-native reimplementation of the signal the Rust-family packs
share via ``rust_wasm.overflow`` (amount-like operand names paired with a bare
arithmetic operator); TON is not Rust, so the pack does not import it.
"""

from __future__ import annotations

import re

from audit_core.ton.checks import _common
from audit_core.ton.detectors import DetectorContext, register
from audit_core.ton.findings import Finding

_CATEGORY = "unchecked-arithmetic"

_GUARDED = re.compile(r"\bmuldiv\w*\s*\(")
_ARITH = re.compile(r"[A-Za-z0-9_.\)\]]\s*([+\-*])\s*[A-Za-z0-9_.\(]")
_ASSIGN_ARITH = re.compile(r"([+\-*])=")


def _is_noise(line: str) -> bool:
    s = line.strip()
    return not s or s.startswith(("//", ";;", "*"))


class UncheckedArithmetic:
    id = "ton.unchecked-arithmetic"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        findings: list[Finding] = []
        for sf in ctx.sources:
            for i, raw in enumerate(sf.text.splitlines(), start=1):
                if _is_noise(raw):
                    continue
                code = _common.strip_literals(raw)
                if _GUARDED.search(code):
                    continue
                if not _common.AMOUNT_HINT.search(code):
                    continue
                m = _ARITH.search(code) or _ASSIGN_ARITH.search(code)
                if not m:
                    continue
                findings.append(Finding(
                    detector=self.id,
                    category=self.category,
                    severity="medium",
                    confidence=0.5,
                    message=(
                        f"unchecked '{m.group(1)}' on an amount-like value; "
                        f"use muldiv/an explicit range guard"
                    ),
                    file=sf.path,
                    line=i,
                ))
        return findings


DETECTOR = UncheckedArithmetic()
register(DETECTOR)
