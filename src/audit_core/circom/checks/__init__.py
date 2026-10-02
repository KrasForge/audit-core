"""Circom detector implementations.

Importing this package registers every detector with the pack registry (each
module calls ``register`` at import time). :func:`run_findings` builds the
findings artefact payload for a context.

Two kinds of check live here. The first is what circomspect structurally does
not do: an `assert()` standing in for a constraint, and the public-input binding
it cannot judge because it never reads the `component main {public [...]}` list.
(#3706)

The second is the toolchain-free floor under circomspect's own passes — the
unconstrained `<--`, the comparator input with no range check, the division by
an unproven-non-zero divisor. circomspect needs a Rust toolchain, and a target
audited on a machine without one used to get no circuit coverage at all for the
three most common soundness shapes. They are statement-scoped pattern checks,
not dataflow, so each is written to err towards silence; and when circomspect
did run over the whole corpus its findings supersede them (see
:data:`SUPERSEDED_BY_CIRCOMSPECT`). The same five checks are what the p3
``circom_scan`` detector runs — the shape vocabulary is defined once, here, and
p3 maps it onto its own ids through :data:`audit_core.circom.taxonomy.SCAN_SHAPES`.
(#3705)
"""

from __future__ import annotations

from audit_core.circom.checks import (  # noqa: F401
    _common,
    assert_not_constraint,
    public_signal_binding,
    range_check,
    unconstrained_division,
    under_constrained,
)
from audit_core.circom.detectors import DetectorContext, all_detectors, run_all
from audit_core.circom.findings import Finding

#: Categories circomspect's dataflow passes cover (`CS0017`, `CS0014`/`CS0010`,
#: `CS0015`). When circomspect analysed the whole corpus, the pack's pattern
#: checks for these are the less precise copy of a finding it already reports,
#: so they are dropped rather than filed twice under two detector ids. A run
#: that recorded a coverage limitation keeps them: circomspect did not read every
#: file, and the pattern checks are then the only coverage the rest has.
SUPERSEDED_BY_CIRCOMSPECT = frozenset(
    {"under-constrained", "range-check-missing", "unconstrained-division"})


def _circomspect_covered_everything(tools: list[dict] | None) -> bool:
    return any(
        # `ok`, not `ran`: an errored run also reads `ran`, and it analysed
        # nothing that could supersede a check.
        t.get("tool") == "circomspect" and t.get("ok")
        and not t.get("coverageLimitation")
        for t in (tools or []) if isinstance(t, dict))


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
    if _circomspect_covered_everything(tools):
        findings = [f for f in findings
                    if f.category not in SUPERSEDED_BY_CIRCOMSPECT]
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
