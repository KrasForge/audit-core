"""Detector: unchecked integer arithmetic.

Soroban contracts are Rust compiled to Wasm and shipped as release builds, where
overflow checks are off by default, so raw ``+``/``-``/``*`` on ``i128`` token
amounts or balances can wrap silently. This reuses the shared Rust-family
overflow scan and tags hits with the Soroban taxonomy. When the crate re-enables
``overflow-checks`` for the release profile the risk is lower and the findings
are downgraded rather than dropped.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.overflow import release_overflow_checks, scan_sources
from audit_core.soroban.detectors import DetectorContext, register
from audit_core.soroban.findings import Finding

_CATEGORY = "unchecked-arithmetic"


def _overflow_checks_enabled(program_dir: Path) -> bool:
    for cargo in Path(program_dir).rglob("Cargo.toml"):
        if "target" in cargo.parts:
            continue
        try:
            if release_overflow_checks(cargo.read_text(errors="replace")) is True:
                return True
        except OSError:
            continue
    return False


class UncheckedArithmetic:
    id = "soroban.unchecked-arithmetic"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        hits = scan_sources([(sf.path, sf.text) for sf in ctx.sources])
        if not hits:
            return []
        guarded = _overflow_checks_enabled(ctx.program_dir)
        severity = "low" if guarded else "medium"
        confidence = 0.3 if guarded else 0.5
        note = " (release overflow-checks enabled)" if guarded else ""
        return [
            Finding(
                detector=self.id,
                category=self.category,
                severity=severity,
                confidence=confidence,
                message=(
                    f"unchecked '{h.operator}' on an amount-like value; use "
                    f"checked_/saturating_ math{note}"
                ),
                file=h.file,
                line=h.line,
            )
            for h in hits
        ]


DETECTOR = UncheckedArithmetic()
register(DETECTOR)
