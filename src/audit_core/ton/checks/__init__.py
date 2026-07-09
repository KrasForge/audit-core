"""TON detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.
"""

from __future__ import annotations

from audit_core.ton.checks import (  # noqa: F401
    _common,
    access_control,
    division_by_zero,
    dos_griefing,
    emergency_pause,
    governance_flashloan,
    improper_message_mode,
    input_validation,
    mev_ordering,
    missing_bounce_handling,
    native_value_accounting,
    oracle_validation,
    precision_loss,
    reentrancy,
    replay_seqno,
    rounding_direction,
    signature_safety,
    storage_growth,
    token_compatibility,
    unchecked_arithmetic,
    unchecked_return,
    unchecked_sender,
    upgrade_authority,
    vault_shares,
    weak_randomness,
)
from audit_core.ton.detectors import DetectorContext, all_detectors, run_all
from audit_core.ton.findings import Finding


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
