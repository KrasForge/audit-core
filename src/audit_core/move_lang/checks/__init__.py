"""Move detector implementations.

Importing this package registers every detector with the pack registry.
:func:`run_findings` runs the whole set and assembles the findings payload.
"""

from __future__ import annotations

from audit_core.move_lang.checks import (  # noqa: F401
    _common,
    access_control,
    arithmetic,
    capability_leak,
    dos_griefing,
    economic,
    emergency_pause,
    generic_confusion,
    input_validation,
    mev_ordering,
    native_value,
    oracle,
    precision,
    public_entry,
    randomness,
    reentrancy,
    resource_leak,
    rounding,
    signature_safety,
    sui_ownership,
    token_compat,
    upgrade_authority,
    vault_accounting,
    witness_ownership,
)
from audit_core.move_lang.detectors import DetectorContext, all_detectors, run_all
from audit_core.move_lang.findings import Finding


def load() -> None:
    """Importing the package already registered the detectors."""


def run_findings(ctx: DetectorContext) -> dict:
    findings: list[Finding] = run_all(ctx)
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    _common.clear_cache(ctx)
    return {
        "findings": [f.to_dict() for f in findings],
        "detectorsRun": [d.id for d in all_detectors()],
        "toolsRun": [],
        "counts": counts,
    }
