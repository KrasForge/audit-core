"""Phase 4C — finding proposals via an MCP prepare/apply handshake.

Manual review (Phase 4) is 40-60% of an audit and has no generative assist: the
4A/4B tiers build a risk-ordered review work-queue (``review-prep.synthesisLeads``)
and a 12-objective attack checklist (``review-workspace.attackChecklist``), but
every finding cell is left empty for the auditor to fill by reading code.

This pass turns that blank-page work into review-and-confirm — under **posture B:
the framework never calls an LLM API.** The reasoning lives in the connected MCP
client's model (Claude, Copilot, a custom agent) driving the pipeline. Two
deterministic steps:

1. :func:`prepare_finding_proposal_tasks` — turns the work-queue leads and the
   relevant attack-checklist cells into ordered *tasks* (each a code target +
   objective + the 4A/4B context) plus the ``Finding`` schema and instructions.
   No LLM call.
2. The agent reads the source for each task and returns proposed findings (or
   suspicious sites), or clears the lead.
3. :func:`apply_finding_proposals` — writes each proposal into ``findings.json``
   (or ``suspicious-sites.json``) as ``status="proposed"``, idempotently and
   **never overwriting a finding the auditor has already confirmed** at that
   site, recording what was added/skipped for the audit trail.

The confirm/reject judgment — and genuine novel-bug discovery no upstream signal
points at — stays human. This raises recall and kills blank-page time; it does
not auto-confirm anything.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from pathlib import Path

from audit_core.models import (
    Finding,
    FindingProposalApplyResult,
    FindingProposalTask,
    FindingProposalTasks,
    ManualFindings,
)
from audit_core.phases.p4_manual_review.manual_findings import (
    _load,
    _match_index,
    _next_id,
    _save,
    add_suspicious_site,
)
from audit_core.runner import log

PHASE = "4C-proposals"

# The Finding fields an agent should return per proposed finding.
_SCHEMA_HINT: dict[str, str] = {
    "kind": '"finding" (default) or "suspicious-site"',
    "title": "string — concise finding title",
    "file": "string — path to the affected file",
    "line": "int — affected line",
    "severity": "string — Critical | High | Medium | Low | Info (optional)",
    "description": "string — the bug, grounded in the source",
    "hypothesis": "string — the attack hypothesis to prove",
    "riskCluster": "string — the risk cluster this belongs to",
    "attackObjective": "int — the attack-checklist objective, if applicable",
    "lane": "string — the review lane",
    "needsPoc": "bool — needs a Phase-6 PoC",
    "needsFuzz": "bool — needs Phase-5 fuzzing",
    "needsFormal": "bool — needs formal verification",
    "function": "string — (suspicious-site only) affected function",
    "reason": "string — (suspicious-site only) why it is suspicious",
}

_INSTRUCTIONS = (
    "Investigate this review lead: read the referenced source (the target file / "
    "contract / entry point) for the stated objective. If you find a plausible "
    "bug, return a proposed finding matching the schema; if it is only a "
    "not-yet-confirmed lead, return it as kind=\"suspicious-site\"; if the code "
    "is safe on this axis, return nothing for it. Ground every claim in the "
    "source — do not fabricate. These are proposals the auditor will confirm or "
    "reject; they are written with status=\"proposed\"."
)

_STATUS_PROPOSED = "proposed"


def _log(msg: str) -> None:
    log(PHASE, msg)


def _as_int(v: object) -> int:
    """Tolerant int coercion — a non-numeric agent value degrades to 0 rather
    than raising and aborting the whole apply batch."""
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return 0


def prepare_finding_proposal_tasks(
    review_prep: dict,
    review_workspace: dict,
    *,
    max_tasks: int = 40,
    output_dir: Path | None = None,
) -> dict:
    """Prepare the Phase-4 finding-proposal tasks (posture-B *prepare* step).

    Deterministic — no LLM call. Builds tasks from the 4A work-queue leads
    (highest priority first) and the relevant 4B attack-checklist cells, capped
    to *max_tasks*. Writes ``finding-proposal-tasks.json`` when *output_dir* is
    given.
    """
    tasks: list[FindingProposalTask] = []

    # 1. Risk-ordered synthesis leads (the auditor's actual work queue).
    leads = review_prep.get("synthesisLeads") if isinstance(review_prep, dict) else None
    for i, lead in enumerate(leads or []):
        if not isinstance(lead, dict):
            continue
        tasks.append(FindingProposalTask(
            taskId=f"lead-{i}",
            kind="lead",
            target=str(lead.get("entryPoint", "")),
            objective="review the highest-risk entry point end to end",
            # Tolerant coercion: a non-numeric finalPriority (e.g. "high" from a
            # reconstructed review-prep.json) must degrade to 0, not raise and
            # abort the whole prepare step.
            priority=_as_int(lead.get("finalPriority", 0)),
            context=lead,
            instructions=_INSTRUCTIONS,
        ))

    # 2. Relevant attack-checklist cells (contract × objective) not yet worked.
    checklist = (
        review_workspace.get("attackChecklist")
        if isinstance(review_workspace, dict) else None
    )
    for j, cell in enumerate(checklist or []):
        if not isinstance(cell, dict) or not cell.get("relevant"):
            continue
        tasks.append(FindingProposalTask(
            taskId=f"checklist-{j}",
            kind="checklist",
            target=str(cell.get("contract", "")),
            objective=str(cell.get("objectiveLabel", "")),
            priority=0,
            context={"objective": cell.get("objective"),
                     "notes": cell.get("notes", "")},
            instructions=_INSTRUCTIONS,
        ))

    # Highest-priority leads first; cap so the queue stays actionable.
    tasks.sort(key=lambda t: t.priority, reverse=True)
    truncated = len(tasks) > max_tasks
    tasks = tasks[:max_tasks]

    if tasks:
        note = f"{len(tasks)} review task(s) prepared for the connected agent"
        if truncated:
            note += f" (capped at {max_tasks}; raise --max-tasks for more)"
    else:
        note = (
            "no review leads or relevant attack-checklist cells found — run 4A "
            "review-prep and 4B review-workspace first"
        )
    _log(note)

    result = FindingProposalTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "finding-proposal-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def _normalise_proposals(proposals: object) -> list[dict]:
    """Accept ``{"proposals": [...]}`` or a bare list of proposal objects."""
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        return [p for p in proposals if isinstance(p, dict)]
    return []


def apply_finding_proposals(
    proposals: object,
    *,
    output_dir: Path,
) -> dict:
    """Apply agent-proposed findings / sites (posture-B *apply* step).

    Writes each proposal into ``findings.json`` (``status="proposed"``) or, when
    ``kind == "suspicious-site"``, into ``suspicious-sites.json``. A finding
    proposal is **skipped** when a finding already exists at the same
    ``(file, line, title)`` with a status other than ``proposed`` — i.e. the
    auditor has confirmed/edited it — so agent output never overwrites human
    work. Records what was added/skipped for the audit trail.
    """
    rows = _normalise_proposals(proposals)
    findings_path = output_dir / "findings.json"

    raw = _load(findings_path)
    existing = raw.get("findings", [])
    findings_list = [
        Finding(**{k: e[k] for k in Finding.__dataclass_fields__ if k in e})
        for e in existing
    ]

    added: list[dict] = []
    sites_added: list[dict] = []
    skipped: list[dict] = []

    for p in rows:
        if p.get("kind") == "suspicious-site":
            add_suspicious_site(
                output_dir,
                file=str(p.get("file", "")),
                function=str(p.get("function", "")),
                reason=str(p.get("reason", "") or p.get("description", "")),
                lane=str(p.get("lane", "")),
                severity=str(p.get("severity", "")),
                hypothesis=str(p.get("hypothesis", "")),
                riskCluster=str(p.get("riskCluster", "")),
            )
            sites_added.append({"file": p.get("file", ""),
                                "function": p.get("function", "")})
            continue

        title = str(p.get("title", ""))
        file = str(p.get("file", ""))
        line = _as_int(p.get("line", 0))

        # Never overwrite a finding the auditor has already confirmed at this
        # site (any status other than "proposed").
        idx = _match_index(
            [asdict(f) for f in findings_list], ("file", "line", "title"),
            (file, line, title),
        )
        if idx is not None and findings_list[idx].status not in ("", _STATUS_PROPOSED):
            skipped.append({"title": title, "file": file, "line": line,
                            "reason": f"confirmed finding exists "
                                      f"(status={findings_list[idx].status})"})
            continue

        entry = Finding(
            id=(findings_list[idx].id if idx is not None
                else _next_id("F-", [asdict(f) for f in findings_list])),
            lane=str(p.get("lane", "")),
            status=_STATUS_PROPOSED,
            severity=str(p.get("severity", "")),
            title=title,
            file=file,
            line=line,
            description=str(p.get("description", "")),
            riskCluster=str(p.get("riskCluster", "")),
            attackObjective=_as_int(p.get("attackObjective", 0)),
            hypothesis=str(p.get("hypothesis", "")),
            needsPoc=bool(p.get("needsPoc", False)),
            needsFuzz=bool(p.get("needsFuzz", False)),
            needsFormal=bool(p.get("needsFormal", False)),
        )
        if idx is not None:
            findings_list[idx] = entry
        else:
            findings_list.append(entry)
        added.append({"id": entry.id, "title": title, "file": file, "line": line})

    result_findings = ManualFindings(findings=findings_list, notes=raw.get("notes", ""))
    _save(findings_path, result_findings.to_dict())

    notes = (
        f"added {len(added)} proposed finding(s), {len(sites_added)} suspicious "
        f"site(s); {len(skipped)} skipped (already confirmed)"
    )
    _log(notes)
    result = FindingProposalApplyResult(
        findingsAdded=added, sitesAdded=sites_added, skipped=skipped,
        addedCount=len(added) + len(sites_added), notes=notes,
    )
    (output_dir / "finding-proposals-applied.json").write_text(
        json.dumps({**result.to_dict(), "proposals": rows}, indent=2) + "\n"
    )
    return result.to_dict()
