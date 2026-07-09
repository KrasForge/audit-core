"""Soroban detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.

The scaffold ships no concrete detectors yet (only shared helpers in
``_common``); the registry is intentionally empty until the detector follow-up.
"""

from __future__ import annotations

from audit_core.soroban.checks import _common  # noqa: F401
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
