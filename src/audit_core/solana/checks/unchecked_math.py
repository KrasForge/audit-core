"""Detector: unchecked integer math.

Solana programs are compiled in release mode, where Rust disables overflow
checks by default, so raw ``+``/``-``/``*`` on lamports or token amounts can
wrap silently. This detector reuses the shared Rust-family overflow scan and
tags hits with the Solana taxonomy. When the program re-enables
``overflow-checks`` for the release profile, the risk is lower and the findings
are downgraded rather than dropped.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.rust_wasm.overflow import release_overflow_checks, scan_sources
from audit_core.solana.detectors import DetectorContext, register
from audit_core.solana.findings import Finding

_CATEGORY = "unchecked-math"


def _overflow_checks_enabled(program_dir: Path) -> bool:
    for cargo in program_dir.rglob("Cargo.toml"):
        if "target" in cargo.parts:
            continue
        try:
            if release_overflow_checks(cargo.read_text(errors="replace")) is True:
                return True
        except OSError:
            continue
    return False


class UncheckedMath:
    id = "solana.unchecked-math"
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


DETECTOR = UncheckedMath()
register(DETECTOR)
