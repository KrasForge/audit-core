"""Phase 7C — severity-decision proposals via an MCP prepare/apply handshake.

The final accountable severity is the auditor's call; today ``assign_severity``
mechanically picks ``calibration.severitySuggestion → rubric → typical`` and the
``finalSeverity`` / ``justification`` keys are left for the auditor to add (the
7C merge preserves them). This pass lets a connected **MCP client's model**
propose a ``finalSeverity`` and a written ``justification`` — without the
framework ever calling an LLM API (posture B).

1. :func:`prepare_severity_decision_tasks` — one task per finding carrying the
   7A prep signals (rubric, typical severity, calibrated confidence, triage
   pre-fills) and the 7B calibration signals (severity suggestion, the prior
   ``llmSeverity`` + ``severityReasoning``, chain rationale, warnings). No LLM
   call.
2. The agent weighs the signals and proposes ``finalSeverity`` + ``justification``.
3. :func:`apply_severity_decisions` — writes those keys onto the matching
   ``triaged-findings.json`` records (free-form keys the 7C merge already
   preserves), never overwriting a ``finalSeverity`` the auditor has already
   set. The accountable grade stays human; this proposes and justifies it.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    SeverityDecisionApplyResult,
    SeverityDecisionTask,
    SeverityDecisionTasks,
)
from audit_core.runner import log

PHASE = "7C-proposals"

_SCHEMA_HINT: dict[str, str] = {
    "finalSeverity": "string — Critical | High | Medium | Low | Info",
    "justification": "string — why this grade, citing the signals / rubric",
    "overrides": "list[string] — (optional) what you overrode and why",
}

_INSTRUCTIONS = (
    "Weigh the 7A prep + 7B calibration signals for this finding and propose a "
    "final severity with a written justification. Reconcile any divergence "
    "(e.g. the prior llmSeverity vs the suggestion) explicitly. Return a JSON "
    "object keyed by findingId. This is a proposal the auditor confirms — they "
    "own the accountable grade."
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def _index(source: dict) -> dict[str, dict]:
    out: dict[str, dict] = {}
    rows = source.get("findings") if isinstance(source, dict) else None
    if not isinstance(rows, list):
        return out
    for r in rows:
        if isinstance(r, dict):
            fid = str(r.get("findingId") or r.get("id") or "")
            if fid:
                out[fid] = r
    return out


def prepare_severity_decision_tasks(
    severity_prep: dict,
    severity_calibration: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Prepare severity-decision tasks (posture-B *prepare* step). Deterministic,
    no LLM call. Writes ``severity-decision-tasks.json`` when *output_dir* is
    given."""
    prep = _index(severity_prep)
    cal = _index(severity_calibration)

    tasks: list[SeverityDecisionTask] = []
    for fid in list(prep.keys()) + [k for k in cal if k not in prep]:
        p = prep.get(fid, {})
        c = cal.get(fid, {})
        tasks.append(SeverityDecisionTask(
            findingId=fid,
            title=str(p.get("title") or c.get("title") or ""),
            targetFields=["finalSeverity", "justification"],
            context={
                "prep": {
                    "typicalSeverity": p.get("typicalSeverity"),
                    "impactCategory": p.get("impactCategory"),
                    "accessLevel": p.get("accessLevel"),
                    "scope": p.get("scope"),
                    "platformRubric": p.get("platformRubric"),
                    "confidence": p.get("confidence"),
                    "triagePreFill": p.get("triagePreFill"),
                    "duplicateLikelihood": p.get("duplicateLikelihood"),
                },
                "calibration": {
                    "severitySuggestion": c.get("severitySuggestion"),
                    "llmSeverity": c.get("llmSeverity"),
                    "severityReasoning": c.get("severityReasoning"),
                    "chainDetection": c.get("chainDetection"),
                    "conditionAnnotation": c.get("conditionAnnotation"),
                    "designVsImpl": c.get("designVsImpl"),
                    "calibrationWarnings": c.get("calibrationWarnings"),
                },
            },
            instructions=_INSTRUCTIONS,
        ))

    note = (
        f"{len(tasks)} severity decision(s) prepared for the connected agent"
        if tasks else
        "no findings in severity-prep / severity-calibration — run 7A and 7B first"
    )
    _log(note)
    result = SeverityDecisionTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "severity-decision-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def _normalise(proposals: object) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        for r in proposals:
            if isinstance(r, dict):
                fid = str(r.get("findingId") or r.get("id") or "")
                if fid:
                    out[fid] = {k: v for k, v in r.items()
                                if k not in ("findingId", "id")}
    elif isinstance(proposals, dict):
        for fid, v in proposals.items():
            if isinstance(v, dict):
                out[str(fid)] = v
    return out


def apply_severity_decisions(
    triaged_findings: dict,
    proposals: object,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Apply proposed final severities (posture-B *apply* step).

    Writes ``finalSeverity`` / ``justification`` / ``overrides`` onto the
    matching ``triaged-findings.json`` records (free-form keys the 7C merge
    preserves), never overwriting a ``finalSeverity`` the auditor already set.
    """
    findings = triaged_findings.get("findings") or []
    # Match ``prepare``'s key precedence (``_index`` keys by ``findingId or id``
    # and emits tasks under ``findingId``): a record carrying a distinct
    # ``findingId`` field must resolve under that same key on apply, not silently
    # drop into ``skipped: unknown finding id``.
    by_id = {
        str(f.get("findingId") or f.get("id") or ""): f
        for f in findings
        if isinstance(f, dict)
    }
    props = _normalise(proposals)

    # ``apply`` matches proposals against the finding *records* in
    # triaged-findings.json, which ``severity_triage`` (7C) writes. If that file
    # holds no records yet (``prepare_severity_decisions`` only writes the
    # decision-*task* list, never the records), every proposal would fail with the
    # generic "unknown finding id" — masking the real cause: 7C has not run. Emit
    # an actionable diagnostic instead so the fix ("run severity_triage first") is
    # obvious. (#1959)
    no_records = not by_id
    empty_reason = (
        "triaged-findings.json has no finding records — run severity_triage (7C) "
        "before apply_severity_decisions"
    )

    applied: list[dict] = []
    skipped: list[dict] = []
    for fid, fields in props.items():
        f = by_id.get(fid)
        if f is None:
            skipped.append({
                "findingId": fid,
                "reason": empty_reason if no_records else "unknown finding id",
            })
            continue
        if f.get("finalSeverity"):
            skipped.append({"findingId": fid,
                            "reason": "finalSeverity already set by auditor"})
            continue
        set_keys: list[str] = []
        for key in ("finalSeverity", "justification", "overrides"):
            if not fields.get(key):
                continue
            if f.get(key):  # never clobber a value the auditor already wrote
                skipped.append({"findingId": fid, "field": key,
                                "reason": "already set by auditor"})
                continue
            f[key] = fields[key]
            set_keys.append(key)
        if set_keys:
            applied.append({"findingId": fid, "setKeys": set_keys,
                            "finalSeverity": f.get("finalSeverity", "")})

    notes = (f"applied {len(applied)} severity decision(s); "
             f"{len(skipped)} skipped")
    _log(notes)
    result = SeverityDecisionApplyResult(
        applied=applied, skipped=skipped, appliedCount=len(applied), notes=notes,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "triaged-findings.json").write_text(
            json.dumps(triaged_findings, indent=2) + "\n"
        )
        (output_dir / "severity-decisions-applied.json").write_text(
            json.dumps({**result.to_dict(), "proposals": props}, indent=2) + "\n"
        )
    return {"triagedFindings": triaged_findings, "apply": result.to_dict()}
