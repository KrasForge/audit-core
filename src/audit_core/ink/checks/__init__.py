"""ink! detector implementations.

Importing this package registers every detector. :func:`run_findings` runs the
whole set and assembles the findings payload.
"""

from __future__ import annotations

from audit_core.ink.checks import (  # noqa: F401
    _common,
    access_control,
    allow_reentry,
    arithmetic_precision,
    caller_authorization,
    division_by_zero,
    dos_griefing,
    emergency_pause,
    external_call_ordering,
    governance_flashloan,
    input_validation,
    integer_overflow,
    mev_ordering,
    native_value_accounting,
    oracle_validation,
    reentrancy,
    rounding_direction,
    signature_safety,
    storage_exhaustion,
    token_compatibility,
    unchecked_call,
    upgrade_authority,
    vault_accounting,
    weak_randomness,
    zero_address,
)
from audit_core.ink.detectors import DetectorContext, all_detectors, run_all
from audit_core.ink.findings import Finding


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
