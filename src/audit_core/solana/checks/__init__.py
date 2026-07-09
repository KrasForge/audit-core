"""Solana detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.
"""

from __future__ import annotations

from audit_core.solana.checks import (  # noqa: F401
    _common,
    access_control,
    account_cosplay,
    arbitrary_cpi,
    arithmetic_cast,
    dos_griefing,
    duplicate_mutable,
    emergency_pause,
    governance_flashloan,
    input_validation,
    mev_ordering,
    missing_constraint,
    missing_owner,
    missing_signer,
    native_value_accounting,
    oracle_validation,
    pda_seeds,
    reentrancy,
    remaining_accounts,
    rent_revival,
    rounding_direction,
    signature_safety,
    sysvar_spoofing,
    token_compatibility,
    unchecked_math,
    upgrade_authority,
    vault_share_accounting,
)
from audit_core.solana.detectors import DetectorContext, all_detectors, run_all
from audit_core.solana.findings import Finding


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
