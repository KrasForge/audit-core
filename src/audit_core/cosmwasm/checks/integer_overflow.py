"""Detector: integer overflow.

CosmWasm value math should use ``checked_add`` / ``checked_sub`` (returning an
error) rather than raw ``+`` / ``-``, which panic (aborting the message) or wrap
on plain integers in release builds. This detector reuses the shared Rust-family
overflow scan and tags hits with the CosmWasm taxonomy, downgrading (not
dropping) when the manifest re-enables overflow-checks.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.cosmwasm.detectors import DetectorContext, register
from audit_core.cosmwasm.findings import Finding
from audit_core.rust_wasm.overflow import release_overflow_checks, scan_sources

_CATEGORY = "integer-overflow"


def _overflow_checks_enabled(contract_dir: Path) -> bool:
    for cargo in contract_dir.rglob("Cargo.toml"):
        if "target" in cargo.parts:
            continue
        try:
            if release_overflow_checks(cargo.read_text(errors="replace")) is True:
                return True
        except OSError:
            continue
    return False


class IntegerOverflow:
    id = "cosmwasm.integer-overflow"
    category = _CATEGORY

    def run(self, ctx: DetectorContext) -> list[Finding]:
        hits = scan_sources([(sf.path, sf.text) for sf in ctx.sources])
        if not hits:
            return []
        guarded = _overflow_checks_enabled(ctx.contract_dir)
        severity = "low" if guarded else "medium"
        confidence = 0.3 if guarded else 0.5
        note = " (overflow-checks enabled)" if guarded else ""
        return [
            Finding(
                detector=self.id,
                category=self.category,
                severity=severity,
                confidence=confidence,
                message=(
                    f"unchecked '{h.operator}' on an amount-like value; use "
                    f"checked_add/checked_sub{note}"
                ),
                file=h.file,
                line=h.line,
            )
            for h in hits
        ]


DETECTOR = IntegerOverflow()
register(DETECTOR)
