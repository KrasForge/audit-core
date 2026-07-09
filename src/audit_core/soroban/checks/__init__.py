"""Soroban detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.

Each concrete detector module calls ``register`` at import time, so importing
this package wires the whole Soroban detector suite into the pack registry.
"""

from __future__ import annotations

from audit_core.soroban.checks import (  # noqa: F401
    _common,
    admin_access_control,
    division_by_zero,
    dos_griefing,
    emergency_pause,
    governance_flashloan,
    input_validation,
    mev_ordering,
    missing_require_auth,
    native_value_accounting,
    oracle_validation,
    precision_loss,
    reentrancy,
    rounding_direction,
    signature_safety,
    storage_growth,
    storage_ttl,
    temporary_storage,
    token_compatibility,
    unchecked_arithmetic,
    unsafe_cross_contract,
    unsafe_storage_key,
    upgrade_authority,
    vault_shares,
    weak_randomness,
)
from audit_core.soroban.detectors import DetectorContext, all_detectors, run_all
from audit_core.soroban.findings import Finding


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
