"""Degradation provenance — make "empty ≠ clean" a first-class guarantee (#1290).

The framework is offline-first and degrades when tools are absent, but "I didn't
run the scanner" and "the scanner found nothing" otherwise produce identical
empty artefacts. This module builds a structured provenance block the runner can
stamp on any artefact, and gives downstream consumers the helpers to treat a
``degraded && empty`` result as *unknown* rather than clean.

Distinct from ``audit_core.phases.p0_scoping.provenance_check`` (which records
*code* provenance: commit, submodules, vendored deps).
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from datetime import UTC, datetime

from audit_core.models import RunProvenance, ToolRun

__all__ = [
    "build_provenance",
    "treat_as_unknown",
    "derive_coverage_limitations",
]


def _utc_now_iso() -> str:
    return datetime.now(UTC).replace(microsecond=0).isoformat()


def _coerce_tool(entry: object) -> ToolRun:
    """Accept a ToolRun, a (name, version, ok) tuple, a dict, or a bare name."""
    if isinstance(entry, ToolRun):
        return entry
    if isinstance(entry, Mapping):
        return ToolRun(
            name=str(entry.get("name", "")),
            version=str(entry.get("version", "")),
            ok=bool(entry.get("ok", False)),
        )
    if isinstance(entry, (tuple, list)):
        name = str(entry[0]) if len(entry) > 0 else ""
        version = str(entry[1]) if len(entry) > 1 else ""
        ok = bool(entry[2]) if len(entry) > 2 else True
        return ToolRun(name=name, version=version, ok=ok)
    return ToolRun(name=str(entry), ok=True)


def build_provenance(
    tools_run: Iterable[object] | None = None,
    tools_skipped: Iterable[str] | None = None,
    *,
    generated_at: str | None = None,
) -> RunProvenance:
    """Assemble a :class:`RunProvenance` from what actually ran.

    ``tools_run`` items may be :class:`ToolRun`, ``(name, version, ok)`` tuples,
    dicts, or bare names (assumed ``ok``). ``tools_skipped`` is a list of tool
    names that were absent/skipped.

    ``degraded`` is True if any tool was skipped or any run tool failed.
    ``completeness`` is ``(#run tools that succeeded) / (#run + #skipped)``,
    or ``1.0`` when nothing was expected to run.
    """
    runs = [_coerce_tool(t) for t in (tools_run or [])]
    skipped = [str(s) for s in (tools_skipped or [])]

    total = len(runs) + len(skipped)
    succeeded = sum(1 for t in runs if t.ok)
    completeness = 1.0 if total == 0 else round(succeeded / total, 4)
    degraded = bool(skipped) or any(not t.ok for t in runs)

    return RunProvenance(
        toolsRun=runs,
        toolsSkipped=skipped,
        degraded=degraded,
        completeness=completeness,
        generatedAt=generated_at or _utc_now_iso(),
    )


def treat_as_unknown(prov: RunProvenance | Mapping | None, *, is_empty: bool) -> bool:
    """Return True when an empty result must be treated as *unknown*, not clean.

    A consumer (triage/severity/monitoring gate) calls this: a degraded run that
    produced nothing is unverified, so callers must not read it as a positive.
    """
    if prov is None or not is_empty:
        return False
    degraded = prov.degraded if isinstance(prov, RunProvenance) else bool(prov.get("degraded"))
    return bool(degraded)


def _describe(phase: str, prov: RunProvenance | Mapping) -> str | None:
    """One "Coverage & Limitations" line for a degraded phase, else None."""
    if isinstance(prov, RunProvenance):
        skipped = list(prov.toolsSkipped)
        failed = [t.name for t in prov.toolsRun if not t.ok]
        degraded = prov.degraded
    else:
        skipped = [str(s) for s in (prov.get("toolsSkipped") or [])]
        failed = [
            str((t or {}).get("name", ""))
            for t in (prov.get("toolsRun") or [])
            if not (t or {}).get("ok")
        ]
        failed = [f for f in failed if f]
        degraded = bool(prov.get("degraded"))
    if not degraded:
        return None
    reasons: list[str] = []
    if skipped:
        reasons.append(f"tools skipped/absent: {', '.join(skipped)}")
    if failed:
        reasons.append(f"tools failed: {', '.join(failed)}")
    detail = "; ".join(reasons) if reasons else "coverage was degraded"
    label = phase or "A phase"
    return (
        f"{label}: {detail}. Absence of findings here is unverified (unknown), "
        f"not a clean result."
    )


def derive_coverage_limitations(
    provenances: Mapping[str, RunProvenance | Mapping],
) -> list[str]:
    """Build the auto "Coverage & Limitations" lines from per-phase provenance.

    Only degraded phases contribute a line. Deterministically ordered by phase
    name so report output is stable.
    """
    lines: list[str] = []
    for phase in sorted(provenances):
        line = _describe(phase, provenances[phase])
        if line:
            lines.append(line)
    return lines
