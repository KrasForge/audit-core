"""Phase 10C.D — monitoring-finalisation proposals via an MCP prepare/apply handshake.

Phase 10C (:mod:`manual_monitoring`) populates the human-owned fields of
``monitoring.json`` — ownership, the incident-response playbook, the bug-bounty
programme, and per-monitor thresholds — from CLI/MCP flags, falling back to
generic defaults when the operator supplies nothing. Those defaults are a
mechanical guess at genuinely human decisions (who owns the on-call rotation,
where the war-room lives, what a critical bounty pays). This pass lets a
connected **MCP client's model** *propose* those values — without the framework
ever calling an LLM API (posture B).

1. :func:`prepare_monitoring_finalization_tasks` — one task per still-empty
   human-owned section: ``ownership``, ``incident-response``, ``bug-bounty``,
   and one ``threshold:<monitorId>`` task per monitor left on a placeholder
   threshold. Each carries the current values plus the signals an operator would
   weigh (report finding files to exclude from bounty scope, available runbook
   scaffolds, the calibrated default threshold for the monitor type). No LLM call.
2. The agent proposes concrete values for each task's ``targetFields``.
3. :func:`apply_monitoring_finalization` — writes those values onto
   ``monitoring.json``, never overwriting a value the operator has already set.
   The accountable operational decision stays human; this proposes it.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.models import (
    MonitoringFinalizationApplyResult,
    MonitoringFinalizationTask,
    MonitoringFinalizationTasks,
)
from audit_core.phases.p10_monitoring.manual_monitoring import (
    _DEFAULT_THRESHOLDS,
    _is_placeholder_threshold,
    _report_finding_files,
)
from audit_core.runner import log

PHASE = "10C-proposals"

_SCHEMA_HINT: dict[str, str] = {
    "id": "string — task id: 'ownership' | 'incident-response' | 'bug-bounty' "
          "| 'threshold:<monitorId>'",
    "<field>": "value per the task's targetFields — e.g. owner/onCallRotation, "
               "escalationTree (list), payoutTiers ({critical,high,medium,low}), "
               "or threshold (string)",
}

# Fields the apply step will accept for each section (an allowlist keeps a
# stray proposal key from writing arbitrary data onto monitoring.json).
_OWNERSHIP_FIELDS = ("owner", "onCallRotation")
_IR_FIELDS = (
    "pauseDrillDate", "escalationTree", "warRoomChannel",
    "onChainResponsePlaybook", "pauseTimeToExecuteSeconds",
)
_BOUNTY_FIELDS = ("platform", "scope", "payoutTiers", "triageSLA")


def _log(msg: str) -> None:
    log(PHASE, msg)


def _empty(v: object) -> bool:
    """A field the operator hasn't filled yet: None/""/[]/{} or an all-empty dict
    (e.g. a default ``PayoutTiers`` serialises to all-empty strings)."""
    if v is None or v == "" or v == [] or v == {}:
        return True
    if isinstance(v, dict):
        return all(_empty(x) for x in v.values())
    return False


def _empty_fields(source: dict, keys: tuple[str, ...]) -> list[str]:
    return [k for k in keys if _empty(source.get(k))]


# ── prepare ─────────────────────────────────────────────────────────────


def prepare_monitoring_finalization_tasks(
    monitoring: dict,
    *,
    report: dict | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Prepare monitoring-finalisation tasks (posture-B *prepare* step).

    Deterministic, no LLM call. Emits a task only for a section that still has an
    empty human-owned field, so the agent is never asked to re-fill an
    operator-set value. Writes ``monitoring-finalization-tasks.json`` when
    *output_dir* is given."""
    report = report or {}
    plan = monitoring.get("monitoringPlan") or {}
    ir = monitoring.get("incidentResponse") or {}
    bounty = monitoring.get("bugBounty") or {}
    monitors = plan.get("monitors") or []

    tasks: list[MonitoringFinalizationTask] = []

    # 10C.1 — ownership.
    own_fields = _empty_fields(plan, _OWNERSHIP_FIELDS)
    if own_fields:
        tasks.append(MonitoringFinalizationTask(
            id="ownership", section="ownership", targetFields=own_fields,
            context={
                "currentOwner": plan.get("owner", ""),
                "currentOnCallRotation": plan.get("onCallRotation", ""),
                "coverageSource": plan.get("coverageSource", ""),
                "monitorCount": len(monitors),
            },
            instructions=(
                "Propose the accountable owner and the on-call rotation for this "
                "monitoring plan. Name a team/role, not a placeholder. This is a "
                "proposal the operator confirms — they own the assignment."
            ),
        ))

    # 10C.2 — incident-response playbook.
    ir_fields = _empty_fields(ir, _IR_FIELDS[:3])  # the three judgment fields
    if ir_fields:
        runbooks = [
            s.get("path") for s in (monitoring.get("scaffolds") or [])
            if isinstance(s, dict) and s.get("type") == "incident-runbook"
            and s.get("path")
        ]
        tasks.append(MonitoringFinalizationTask(
            id="incident-response", section="incident-response",
            targetFields=ir_fields,
            context={
                "currentPauseDrillDate": ir.get("pauseDrillDate", ""),
                "currentEscalationTree": ir.get("escalationTree", []),
                "currentWarRoomChannel": ir.get("warRoomChannel", ""),
                "pausePathExists": ir.get("pausePathExists", False),
                "availableRunbooks": runbooks,
            },
            instructions=(
                "Propose the incident-response essentials: a next pause-drill "
                "date, the escalation tree (ordered from first responder to the "
                "protocol multisig), and the war-room channel. This is a proposal "
                "the operator confirms."
            ),
        ))

    # 10C.3 — bug-bounty programme.
    bounty_fields = _empty_fields(bounty, _BOUNTY_FIELDS)
    if bounty_fields:
        tasks.append(MonitoringFinalizationTask(
            id="bug-bounty", section="bug-bounty", targetFields=bounty_fields,
            context={
                "currentPlatform": bounty.get("platform", ""),
                "currentScope": bounty.get("scope", []),
                "currentPayoutTiers": bounty.get("payoutTiers", {}),
                "currentTriageSLA": bounty.get("triageSLA", {}),
                # Findings already in the report are known issues — exclude their
                # files from a proposed scope so the programme doesn't invite
                # re-reports of paid work (doc 10.4.4).
                "reportFindingFiles": sorted(_report_finding_files(report)),
                "knownIssueCount": len(report.get("findings") or []),
            },
            instructions=(
                "Propose the bug-bounty programme: the platform (only if the "
                "protocol actually runs one — leave empty otherwise), the in-scope "
                "contracts (exclude reportFindingFiles — those are known issues), "
                "payout tiers ({critical,high,medium,low}), and triage SLA "
                "({acknowledge,validate,payout}). This is a proposal the operator "
                "confirms."
            ),
        ))

    # 10C.4 — per-monitor threshold calibration.
    for m in monitors:
        if not isinstance(m, dict):
            continue
        if not _is_placeholder_threshold(m.get("threshold") or ""):
            continue
        mid = str(m.get("id") or m.get("type") or "")
        if not mid:
            continue
        tasks.append(MonitoringFinalizationTask(
            id=f"threshold:{mid}", section="threshold", targetFields=["threshold"],
            context={
                "monitorId": mid,
                "monitorType": m.get("type", ""),
                "tool": m.get("tool", ""),
                "trigger": m.get("trigger", ""),
                "severity": m.get("severity", ""),
                "findingId": m.get("findingId", ""),
                "currentThreshold": m.get("threshold", ""),
                "calibratedDefault": _DEFAULT_THRESHOLDS.get(m.get("type", ""), ""),
            },
            instructions=(
                "Propose a concrete alerting threshold for this monitor — a value "
                "an on-call engineer can act on, not a placeholder. Tune the "
                "calibratedDefault to the protocol's real value/velocity. This is "
                "a proposal the operator confirms."
            ),
        ))

    note = (
        f"{len(tasks)} monitoring-finalisation task(s) prepared for the connected agent"
        if tasks else
        "no empty human-owned fields in monitoring.json — run 10A/10B first, or "
        "the plan is already finalised"
    )
    _log(note)
    result = MonitoringFinalizationTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "monitoring-finalization-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


# ── apply ───────────────────────────────────────────────────────────────


def _normalise(proposals: object) -> dict[str, dict]:
    """Accept a list of ``{"id": ..., <field>: ...}`` or a dict keyed by id."""
    out: dict[str, dict] = {}
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        for r in proposals:
            if isinstance(r, dict):
                tid = str(r.get("id") or "")
                if tid:
                    out[tid] = {k: v for k, v in r.items() if k != "id"}
    elif isinstance(proposals, dict):
        for tid, v in proposals.items():
            if isinstance(v, dict):
                out[str(tid)] = v
    return out


def _apply_section(target: dict, fields: dict, allowed: tuple[str, ...]) -> list[str]:
    """Set each allowed proposal field onto *target* where it's still empty.
    Returns the keys actually written."""
    set_keys: list[str] = []
    for key in allowed:
        if key in fields and not _empty(fields[key]) and _empty(target.get(key)):
            target[key] = fields[key]
            set_keys.append(key)
    return set_keys


def apply_monitoring_finalization(
    monitoring: dict,
    proposals: object,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Apply proposed monitoring-finalisation values (posture-B *apply* step).

    Writes onto ``monitoring.json`` in place, never overwriting a value the
    operator already set. *proposals* is a list of
    ``{"id": "ownership"|"incident-response"|"bug-bounty"|"threshold:<id>", ...}``.
    """
    plan = monitoring.setdefault("monitoringPlan", {})
    ir = monitoring.setdefault("incidentResponse", {})
    bounty = monitoring.setdefault("bugBounty", {})
    monitors = plan.get("monitors") or []
    by_mid = {
        str(m.get("id") or m.get("type") or ""): m
        for m in monitors if isinstance(m, dict)
    }
    props = _normalise(proposals)

    applied: list[dict] = []
    skipped: list[dict] = []
    for tid, fields in props.items():
        if tid == "ownership":
            keys = _apply_section(plan, fields, _OWNERSHIP_FIELDS)
        elif tid == "incident-response":
            keys = _apply_section(ir, fields, _IR_FIELDS)
        elif tid == "bug-bounty":
            keys = _apply_section(bounty, fields, _BOUNTY_FIELDS)
        elif tid.startswith("threshold:"):
            mid = tid.split(":", 1)[1]
            m = by_mid.get(mid)
            if m is None:
                skipped.append({"id": tid, "reason": "unknown monitor id"})
                continue
            if not _is_placeholder_threshold(m.get("threshold") or ""):
                skipped.append({"id": tid,
                                "reason": "threshold already set by operator"})
                continue
            # The current threshold is a placeholder (guarded above), so replace
            # it — the empty-only rule the other sections use would refuse to
            # overwrite the non-empty placeholder string.
            th = fields.get("threshold")
            keys = []
            if not _empty(th):
                m["threshold"] = th
                keys = ["threshold"]
        else:
            skipped.append({"id": tid, "reason": "unknown task id"})
            continue

        if keys:
            applied.append({"id": tid, "setKeys": keys})
        else:
            skipped.append({"id": tid, "reason": "no empty field to fill"})

    notes = (f"applied {len(applied)} monitoring-finalisation proposal(s); "
             f"{len(skipped)} skipped")
    _log(notes)
    result = MonitoringFinalizationApplyResult(
        applied=applied, skipped=skipped, appliedCount=len(applied), notes=notes,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        (output_dir / "monitoring.json").write_text(
            json.dumps(monitoring, indent=2) + "\n"
        )
        (output_dir / "monitoring-finalization-applied.json").write_text(
            json.dumps({**result.to_dict(), "proposals": props}, indent=2) + "\n"
        )
    return {"monitoring": monitoring, "apply": result.to_dict()}
