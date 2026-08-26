"""Circom detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.

The set is deliberately small. The pack's detection is mostly the wrapped
circomspect run — it ships real dataflow (`taint_analysis`, `constraint_analysis`)
where a check here can only pattern-match, and reimplementing its passes would
trade a precision tool for noise. What lives here is what circomspect
structurally does not do: an `assert()` standing in for a constraint, and the
public-input binding it cannot judge because it never reads the
`component main {public [...]}` list. (#3706)
"""

from __future__ import annotations

from audit_core.circom.checks import (  # noqa: F401
    _common,
    assert_not_constraint,
    public_signal_binding,
)
from audit_core.circom.detectors import DetectorContext, all_detectors, run_all
from audit_core.circom.findings import Finding


def load() -> None:
    """No-op hook; importing the package already registered the detectors."""


def run_findings(ctx: DetectorContext, *, tools: list[dict] | None = None,
                 tool_findings: list[Finding] | None = None) -> dict:
    """Run all detectors and assemble the findings artefact payload.

    *tool_findings* are the records a wrapped analyzer produced (circomspect),
    already normalised to :class:`Finding`; *tools* are the run envelopes that
    say whether each analyzer ran or degraded. Both are folded in here so the
    artefact carries one findings list and one honest account of what produced
    it.
    """
    findings: list[Finding] = run_all(ctx)
    findings.extend(tool_findings or [])
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity in counts:
            counts[f.severity] += 1
    return {
        "findings": [f.to_dict() for f in findings],
        "detectorsRun": [d.id for d in all_detectors()],
        "toolsRun": tools or [],
        "counts": counts,
    }
