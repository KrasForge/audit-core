"""Phase 8C — report-writeup proposals via an MCP prepare/apply handshake.

Report writing is the phase with the most authoring work: per-finding prose
(title / impact / description / attack scenario / recommendation) and the
executive summary / system overview. ``recommendation`` has no upstream source
and ``description`` was dropped before it reached the report. This pass lets a
connected **MCP client's model** draft that prose — without the framework ever
calling an LLM API (posture B).

1. :func:`prepare_report_writeup_tasks` — one task per report finding carrying
   its structured data (severity, classification, affected code, root cause,
   PoC) plus a ``summary`` task carrying the report meta + severity mix, each
   with the target prose fields and instructions. No LLM call.
2. The agent drafts the prose.
3. :func:`apply_report_writeups` — fills only *blank* prose fields on the
   matching ``report.json`` findings (and the exec summary / overview), never
   overwriting prose the auditor already wrote. ``merge_report`` then preserves
   these on any later rebuild.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.handshake import (
    reconciliation_note,
    task_count,
    unanswered,
)
from audit_core.models import (
    ReportWriteupApplyResult,
    ReportWriteupTask,
    ReportWriteupTasks,
)
from audit_core.redact import redact, relativize_paths
from audit_core.runner import log

PHASE = "8C-proposals"

#: ``poc`` is fillable because a PoC authored after 8A — the normal case, since
#: Phase 6 builds PoCs *after* the report skeleton exists — otherwise had no
#: supported way into the report. It was omitted here, so the documented
#: prepare/apply path silently dropped it and the only way to correct a PoC was
#: to hand-edit report.json. (#3274)
#: ``rootCause`` is fillable for the same reason and a stronger one: it is a
#: REQUIRED section of every per-finding write-up and the ONE author field with
#: no upstream producer on a p4-sourced finding. Excluded here, the documented
#: authoring path could not supply it at all — 26 root causes had to be injected
#: straight into `triaged-findings.json` and `report_prep` re-run, which is the
#: kind of out-of-band repair that makes a run unreproducible. Having no
#: upstream producer is the argument FOR letting the authoring step write it:
#: it is the only step that can. (#3540)
#: `requiredPrivilege` is not prose and not subject to the ste pass: it is a
#: short controlled-vocabulary annotation. It is authorable because #3539's
#: escape hatch had a reader and no writer, so a lead who could SEE the
#: heuristic was wrong had no way to say so, and the keyword scan stayed in
#: charge of the annotation that decides whether a submission reads as
#: trusted-admin. (#3671)
_FINDING_FIELDS = ("title", "impact", "description", "attackScenario",
                   "recommendation", "poc", "rootCause", "requiredPrivilege")
_SUMMARY_FIELDS = ("executiveSummary", "systemOverview")

_SCHEMA_HINT: dict[str, str] = {
    "title": "string: concise finding title",
    "impact": "string: concrete, quantified where possible",
    "description": "string: 1-2 paragraph narrative of the vulnerability",
    "attackScenario": "string: the step-by-step exploit path",
    "recommendation": "string: the concrete fix",
    "rootCause": "string: the defect itself, not its symptom. Required in every "
                 "write-up and authorable only here (#3540)",
    "requiredPrivilege": (
        "string: (optional) the role an attacker must ALREADY hold, overriding "
        "the keyword heuristic. Use 'none, permissionless' when a fresh EOA "
        "can mount it; 'conditional: <state>' when a state precondition rather "
        "than a role gates it; otherwise name the role(s), least-privileged "
        "first (e.g. 'operator or owner')"),
    "executiveSummary": "string: (summary task) narrative of the engagement",
    "systemOverview": "string: (summary task) what the system does + trust model",
}

_INSTRUCTIONS = (
    "Draft the report prose for this item from its structured data, grounded in "
    "the affected source. Return a JSON object keyed by finding id (and "
    "\"summary\" for the executive-summary task). Leave a field empty rather "
    "than fabricate. These are drafts the auditor edits and signs off."
)


def _log(msg: str) -> None:
    log(PHASE, msg)


def prepare_report_writeup_tasks(
    report_prep: dict,
    *,
    output_dir: Path | None = None,
) -> dict:
    """Prepare report-writeup tasks (posture-B *prepare* step). Deterministic,
    no LLM call. Writes ``report-writeup-tasks.json`` when *output_dir* is
    given."""
    prefilled = report_prep.get("preFilled") or []
    tasks: list[ReportWriteupTask] = []

    for f in prefilled:
        if not isinstance(f, dict):
            continue
        rid = str(f.get("assignedId") or f.get("findingId") or "")
        tasks.append(ReportWriteupTask(
            id=rid,
            kind="finding",
            targetFields=list(_FINDING_FIELDS),
            context={
                "severity": f.get("severity"),
                "classification": f.get("classification"),
                "affectedCode": f.get("affectedCode"),
                "rootCause": f.get("rootCause"),
                "poc": f.get("poc"),
                "sourceId": f.get("sourceId"),
                "existing": {k: f.get(k) for k in _FINDING_FIELDS if f.get(k)},
            },
            instructions=_INSTRUCTIONS,
        ))

    # One executive-summary / system-overview task from the report meta.
    meta = report_prep.get("meta") or {}
    if meta or prefilled:
        sev_mix: dict[str, int] = {}
        for f in prefilled:
            if isinstance(f, dict):
                sev = str(f.get("severity", "")).lower()
                if sev:
                    sev_mix[sev] = sev_mix.get(sev, 0) + 1
        tasks.append(ReportWriteupTask(
            id="summary",
            kind="summary",
            targetFields=list(_SUMMARY_FIELDS),
            context={"meta": meta, "severityMix": sev_mix,
                     "findingCount": len(prefilled)},
            instructions=_INSTRUCTIONS,
        ))

    note = (
        f"{len(tasks)} report-writeup task(s) prepared for the connected agent"
        if tasks else "no report-prep findings. Run 8A report-prep first"
    )
    _log(note)
    result = ReportWriteupTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "report-writeup-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def _normalise(proposals: object) -> dict[str, dict]:
    out: dict[str, dict] = {}
    if isinstance(proposals, dict) and "proposals" in proposals:
        proposals = proposals["proposals"]
    if isinstance(proposals, list):
        for r in proposals:
            if isinstance(r, dict):
                rid = str(r.get("id") or r.get("findingId") or "")
                if rid:
                    out[rid] = {k: v for k, v in r.items()
                                if k not in ("id", "findingId")}
    elif isinstance(proposals, dict):
        for rid, v in proposals.items():
            if isinstance(v, dict):
                out[str(rid)] = v
    return out


def apply_report_writeups(
    report: dict,
    proposals: object,
    *,
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> dict:
    """Apply drafted report prose (posture-B *apply* step).

    Fills only *blank* prose fields on the matching ``report.json`` findings and
    the executive summary / overview — never overwriting prose the auditor
    already wrote. Requires an existing ``report.json`` (run 8C ``report-write``
    first); a finding proposal for an unknown id is skipped.

    The caller's *report* dict is not mutated: fills are applied to a shallow
    copy that is returned and persisted, matching the never-mutate-input
    discipline in ``automated_report_prep`` (#1788).

    Outward hygiene, deliberately split (#2207):

    * **Path relativization always runs.** ``report_write`` scrubs report.json
      through ``finalize_report_hygiene`` before writing; this pass writes the
      same file directly, so without it agent prose quoting a scaffold path
      landed absolute in report.json and stayed absolute until the next full
      ``report-write`` — reintroducing exactly the ``/home/<user>/…`` leak #1967
      exists to prevent. It is not a trust question: a portable path is correct
      regardless of who wrote the prose.
    * **Secret redaction runs on each filled field, at write time.** This pass
      used to leave agent-drafted prose verbatim and unredacted, reasoning that
      "render-time redaction still masks secrets on the way out" — but
      ``report.json`` is itself an outward-facing artefact (consumed directly
      by ``bug_reports``/the Immunefi writer, and by anyone reading the JSON
      rather than the rendered Markdown), and it is only re-scrubbed when the
      full 8C ``report_write`` runs again afterward. When it does not — or when
      a sibling field of the same finding was already masked by an *earlier*
      ``report_write`` before this pass filled the rest — the two fields ship
      in permanently different states: one correctly masked, the other raw,
      because ``merge_report``'s "a non-blank existing value is the auditor's
      edit, never touch it" rule means neither is ever revisited by a later
      pass. A finding whose Impact sentence reads "keccak(...) == [REDACTED]"
      while its Description spells out the same hash in full is worse than
      either consistent choice: the value is not protected (it is one field
      away in plain text) and the Impact sentence a reader scans first has had
      its central evidence destroyed for nothing. Each newly-filled string
      value now goes through :func:`~audit_core.redact.redact` before it is
      stored, so ``report.json`` is self-consistent immediately, independent of
      whether ``report_write`` is ever re-run. Arbitrary Markdown/HTML in the
      prose is still not sanitised here.

    Pass *repo* (and *output_dir*) so the relativization has roots to strip;
    with neither, the pass is a no-op.
    """
    # Work on a shallow copy so the caller's report and its finding dicts are
    # never mutated (matches automated_report_prep, #1788). Only blank string
    # prose fields are ever *set*, so shallow copies of the report, the findings
    # list, and each finding dict are sufficient.
    report = {**report}
    findings = report.get("findings")
    if isinstance(findings, list):
        findings = [dict(f) if isinstance(f, dict) else f for f in findings]
        report["findings"] = findings
    else:
        findings = []
    by_id = {str(f.get("id", "")): f for f in findings if isinstance(f, dict)}
    props = _normalise(proposals)
    # Prepared display IDs may have been renumbered by a severity rerun.
    # The task's stable source identity must still describe the receiving row.
    task_sources: dict[str, str] = {}
    if output_dir is not None:
        try:
            prepared = json.loads((output_dir / "report-writeup-tasks.json").read_text())
            task_sources = {
                str(t.get("id") or ""): str((t.get("context") or {}).get("sourceId") or "")
                for t in (prepared.get("tasks", []) if isinstance(prepared, dict) else [])
                if isinstance(t, dict) and isinstance(t.get("context") or {}, dict)
            }
        except (OSError, ValueError):
            pass

    applied: list[dict] = []
    skipped: list[dict] = []
    for rid, fields in props.items():
        if rid == "summary":
            set_keys = []
            # A value `report_write` composed from a template is not the
            # auditor's prose, and refusing to overwrite it made the summary
            # task unapplicable on every first run: 46 of 47 proposals landed
            # and the one that did not was the executive summary. (#3453)
            generated = set(report.get("generatedSummaryFields") or [])
            for key in _SUMMARY_FIELDS:
                if fields.get(key) and (not report.get(key) or key in generated):
                    # Redact at the point drafted prose enters report.json —
                    # this write does not go through `finalize_report_hygiene`,
                    # and nothing else is guaranteed to revisit this field.
                    value = fields[key]
                    report[key] = redact(value) if isinstance(value, str) else value
                    set_keys.append(key)
                    generated.discard(key)
            report["generatedSummaryFields"] = sorted(generated)
            if set_keys:
                applied.append({"id": "summary", "filledFields": set_keys})
            else:
                # The one skip reason that means the phase's headline
                # deliverable was dropped. Say which fields, so it is not one
                # row among forty-six.
                skipped.append({
                    "id": "summary",
                    "reason": (
                        "the executive summary and system overview are already "
                        "hand-authored, so the drafted prose was not applied. "
                        "Blank the fields in report.json to take the draft"
                    ),
                })
            continue
        f = by_id.get(rid)
        if f is None:
            skipped.append({"id": rid, "reason": "unknown report finding id"})
            continue
        expected_source = str(fields.get("sourceId") or task_sources.get(rid) or "")
        if expected_source and expected_source != str(f.get("sourceId") or ""):
            skipped.append({"id": rid, "reason": "source identity changed since "
                            "proposal preparation; regenerate the writeup tasks"})
            continue
        # A field 8A copied verbatim from an upstream artefact is not the
        # auditor's Phase-8 prose, and the blank-only rule made it permanently
        # unreachable: `description` is always seeded from the p4 finding, so
        # it was filled 0 times across 57 findings while this tool reported
        # `skipped: 0` — and it carried 105 of the report's 200 em dashes, the
        # one field the ste-plain-writing pass could not touch. Same contract
        # as `generatedSummaryFields` above: machine-seeded loses to an
        # authored draft, genuine auditor prose does not. (#3623)
        seeded = set(f.get("seededFields") or [])
        filled, retained = [], []
        for key in _FINDING_FIELDS:
            if not fields.get(key):
                continue
            if not f.get(key) or key in seeded:
                # Same rationale as the summary loop above: redact here,
                # because this write bypasses `finalize_report_hygiene` and a
                # sibling field of the same finding may already have been
                # masked by an earlier `report_write` — leaving the two
                # permanently inconsistent if this one is never revisited.
                value = fields[key]
                f[key] = redact(value) if isinstance(value, str) else value
                filled.append(key)
                seeded.discard(key)
            else:
                # Declined, and SAID so. Collapsing this into nothing made a
                # finding where 5 of 7 fields filled indistinguishable from one
                # where all 7 did.
                retained.append(key)
        f["seededFields"] = sorted(seeded)
        row = {"id": rid, "filledFields": filled}
        if retained:
            row["retainedFields"] = retained
        if filled:
            applied.append(row)
        else:
            skipped.append({
                "id": rid,
                "reason": (
                    "every proposed field already carries authored prose "
                    f"({', '.join(retained)})" if retained
                    else "no blank fields to fill"
                ),
                "retainedFields": retained,
            })

    tasks = task_count(output_dir, "report-writeup-tasks.json")
    left = unanswered(tasks, len(props))
    retained_rows = [
        r for r in (applied + skipped) if r.get("retainedFields")]
    notes = (f"applied prose to {len(applied)} item(s); {len(skipped)} skipped")
    if retained_rows:
        # A decline is a coverage fact about the shipped prose, so it goes in
        # the headline rather than only in the rows. (#3623)
        kept: dict[str, int] = {}
        for r in retained_rows:
            for key in r["retainedFields"]:
                kept[key] = kept.get(key, 0) + 1
        notes += (
            f". {len(retained_rows)} finding(s) kept prose this pass did not "
            f"overwrite ("
            + ", ".join(f"{k} x{n}" for k, n in sorted(kept.items()))
            + "); that text was NOT authored in Phase 8"
        )
    reconciled = reconciliation_note(
        tasks, len(props), noun="report-writeup task", subject="finding")
    if reconciled:
        notes += f". {reconciled}"
    _log(notes)
    result = ReportWriteupApplyResult(
        taskCount=tasks, unansweredCount=left, retainedCount=len(retained_rows),
        applied=applied, skipped=skipped, appliedCount=len(applied), notes=notes,
        proposals=props,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        # Relativize before persisting so report.json's path-hygiene guarantee
        # does not depend on which tool wrote it last. (#2207, #1967)
        roots = [str(x) for x in (output_dir, repo) if x]
        if roots:
            relativized = relativize_paths(report, roots)
            if isinstance(relativized, dict):
                report = relativized
        atomic_write_text(
            output_dir / "report.json",
            json.dumps(report, indent=2) + "\n"
        )
        # Re-render `report.md` from the merged report. `report.md` is written
        # by `report_write` — the step BEFORE this one — so without this the
        # deliverable a human reads kept the machine-seeded 8A prose while
        # report.json carried the authored write-ups, i.e. the two documents
        # disagreed and the worse one was the one that ships. Unconditional,
        # not behind `--markdown`: that flag renders this pass's own RECEIPT
        # (report-writeups-applied.md), and a report.json that disagrees with
        # its own report.md is never a state anyone wants. Same class as
        # #3623 — the authored value reached the artefact and not the reader.
        # (#3700)
        from audit_core.render import render

        body = render("report.json", report)
        if body:
            atomic_write_text(output_dir / "report.md", body + "\n")
        atomic_write_text(
            output_dir / "report-writeups-applied.json",
            json.dumps(result.to_dict(), indent=2) + "\n"
        )
    return {"report": report, "apply": result.to_dict()}
