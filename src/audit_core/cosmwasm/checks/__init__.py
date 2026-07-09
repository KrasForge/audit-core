"""CosmWasm detector implementations.

Importing this package registers every detector. :func:`run_findings` runs the
whole set and assembles the findings payload.
"""

from __future__ import annotations

from audit_core.cosmwasm.checks import (  # noqa: F401
    _common,
    access_control,
    dos_griefing,
    emergency_pause,
    funds_accounting,
    governance_flashloan,
    ibc_handling,
    input_validation,
    integer_overflow,
    mev_ordering,
    migrate_auth,
    missing_admin,
    native_value_accounting,
    oracle_validation,
    precision_arithmetic,
    reply_reentrancy,
    rounding_direction,
    signature_safety,
    submsg_reply_safety,
    token_compatibility,
    unbounded_iteration,
    unchecked_address,
    upgrade_authority,
    vault_share_accounting,
)
from audit_core.cosmwasm.detectors import DetectorContext, all_detectors, run_all
from audit_core.cosmwasm.findings import Finding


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
