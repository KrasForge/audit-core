"""Cardano (Aiken) detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.
"""

from __future__ import annotations

from audit_core.cardano.checks import (  # noqa: F401
    _common,
    arithmetic_overflow,
    division_by_zero,
    dos_griefing,
    double_satisfaction,
    input_validation,
    mev_ordering,
    missing_datum_check,
    missing_signer_check,
    missing_value_check,
    missing_value_conservation,
    oracle_datum_staleness,
    output_address_check,
    precision_loss,
    redeemer_datum_confusion,
    reference_input_trust,
    rounding_direction,
    signature_safety,
    staking_control,
    unbounded_datum,
    unbounded_validity_range,
    unchecked_mint,
    upgrade_authority,
    weak_randomness,
)
from audit_core.cardano.detectors import DetectorContext, all_detectors, run_all
from audit_core.cardano.findings import Finding


def load() -> None:
    """No-op hook; importing the package already registered the detectors."""


def run_findings(ctx: DetectorContext) -> dict:
    """Run all detectors and assemble the findings artefact payload."""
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
