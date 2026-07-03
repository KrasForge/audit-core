"""CosmWasm detector implementations.

Importing this package registers every detector. :func:`run_findings` runs the
whole set and assembles the findings payload.
"""

from __future__ import annotations

from audit_core.cosmwasm.checks import (  # noqa: F401
    _common,
    funds_accounting,
    ibc_handling,
    integer_overflow,
    migrate_auth,
    missing_admin,
    reply_reentrancy,
    unbounded_iteration,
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
