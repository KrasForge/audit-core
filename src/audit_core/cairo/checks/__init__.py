"""Cairo detector implementations.

Importing this package registers every detector. :func:`run_findings` runs the
whole set and assembles the findings payload.
"""

from __future__ import annotations

from audit_core.cairo.checks import (  # noqa: F401
    _common,
    access_control,
    account_abstraction,
    arithmetic_precision,
    dos_griefing,
    emergency_pause,
    felt_overflow,
    governance_flashloan,
    input_validation,
    l1_handler_auth,
    library_call,
    message_replay,
    mev_ordering,
    native_value_accounting,
    oracle_validation,
    reentrancy,
    reentrancy_callback,
    rounding_direction,
    signature_safety,
    storage_collision,
    token_compatibility,
    unchecked_syscall,
    upgrade_authority,
    vault_share_accounting,
)
from audit_core.cairo.detectors import DetectorContext, all_detectors, run_all
from audit_core.cairo.findings import Finding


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
