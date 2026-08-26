"""circomspect, wrapped for the pack.

The run itself is :mod:`audit_core.phases.p3_automated_triage.circomspect_analysis`,
imported rather than reimplemented. That module already learned the three things
circomspect's output blurs — exit code 1 means "issues found" and not failure,
`P…`/`T…` diagnostics are a failure to analyse rather than a circuit bug, and
severity has to read the secondary labels that say where a signal IS constrained
(#3704). A second copy here would drift from all three.

This module is the adapter: engine ``StaticAnalysisFinding`` → pack ``Finding``,
plus the run envelope the pack's `toolsRun` reports. The lost-coverage
diagnostics become an `analysis-degraded` finding so a partly-analysed circuit
cannot read as a clean one in the pack artefact either.
"""

from __future__ import annotations

from pathlib import Path

from audit_core.circom.findings import Finding

#: Engine severity (Title-case) → pack severity (lower-case).
_SEVERITY_TO_PACK = {
    "Critical": "high",
    "High": "high",
    "Medium": "medium",
    "Low": "low",
    "Informational": "info",
}

#: circomspect rule id → pack taxonomy category. A rule with no entry falls back
#: to circuit hygiene, which is where its unmapped kin live.
_CATEGORY_BY_RULE = {
    "CA01": "under-constrained",
    "CA02": "under-constrained",
    "CA03": "under-constrained",
    "CS0005": "under-constrained",
    "CS0013": "under-constrained",
    "CS0017": "under-constrained",
    "CS0014": "range-check-missing",
    "CS0010": "range-check-missing",
    "CS0015": "unconstrained-division",
    "CS0003": "field-arithmetic",
    "CS0004": "field-arithmetic",
    "CS0016": "field-arithmetic",
}

_DEFAULT_CATEGORY = "circuit-hygiene"


def _category_for(rule_id: str) -> str:
    return _CATEGORY_BY_RULE.get(rule_id, _DEFAULT_CATEGORY)


def run_circomspect(
    circuit_dir: Path, *, skip_tools: bool = False, timeout: int = 600,
) -> tuple[dict, list[Finding]]:
    """Run circomspect over *circuit_dir* → ``(envelope, findings)``.

    The envelope is the pack's `toolsRun` record: ``ran`` / ``ok`` plus the
    `skippedReason` when the binary is absent, `--skip-tools` was passed, or the
    target ships no circuit. Never raises — a missing analyzer is the ordinary
    degradation path.
    """
    from audit_core.phases.p3_automated_triage.circomspect_analysis import (
        run_circomspect_analysis,
    )

    analysis = run_circomspect_analysis(
        Path(circuit_dir), skip_tools=skip_tools, timeout=timeout)
    row = analysis.runs[0] if analysis.runs else None
    if row is None:
        return ({"tool": "circomspect", "ran": False, "ok": False,
                 "skippedReason": "circomspect produced no run record"}, [])

    envelope = {
        "tool": "circomspect",
        "ran": row.status != "skipped",
        "ok": row.status == "ok",
        "skippedReason": row.skippedReason,
        "returnCode": row.returnCode,
        "findings": len(row.findings),
    }
    if row.coverageLimitation:
        envelope["coverageLimitation"] = row.coverageLimitation

    findings = [
        Finding(
            detector=f"circomspect.{f.detector}",
            category=_category_for(f.detector),
            severity=_SEVERITY_TO_PACK.get(f.severity, "info"),
            confidence=0.7,
            message=f.description,
            file=f.file,
            line=f.line,
        )
        for f in row.findings
    ]

    # Lost coverage is a finding of its own here. The engine artefact records it
    # as the run's `coverageLimitation`, but the pack's findings.json is what
    # `pack_bridge` folds into p7 — so without this a circuit whose includes
    # never resolved would reach the report as a clean scan.
    if row.coverageLimitation:
        findings.append(Finding(
            detector="circomspect.coverage",
            category="analysis-degraded",
            severity="info",
            confidence=1.0,
            message=row.coverageLimitation,
        ))
    return envelope, findings
