"""Phase 7C — severity-decision proposals via an MCP prepare/apply handshake.

The final accountable severity is the auditor's call; today ``assign_severity``
mechanically picks ``calibration.severitySuggestion → rubric → typical`` and the
``finalSeverity`` / ``justification`` keys are left for the auditor to add (the
7C merge preserves them). This pass lets a connected **MCP client's model**
propose a ``finalSeverity`` and a written ``justification`` — without the
framework ever calling an LLM API (posture B).

1. :func:`prepare_severity_decision_tasks` — one task per finding carrying the
   7A prep signals (rubric, typical severity, calibrated confidence, triage
   pre-fills) and the 7B calibration signals (severity suggestion, chain
   detection + rationale, condition annotation, design-vs-impl, warnings). No
   LLM call.
2. The agent weighs the signals and proposes ``finalSeverity`` + ``justification``.
3. :func:`apply_severity_decisions` — writes those keys onto the matching
   ``triaged-findings.json`` records (free-form keys the 7C merge already
   preserves), never overwriting a ``finalSeverity`` the auditor has already
   set. The accountable grade stays human; this proposes and justifies it.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core.artifact_io import atomic_write_text
from audit_core.exploit_chaining import OFF_LADDER_LABELS, canonical_severity
from audit_core.handshake import (
    reconciliation_note,
    task_count,
    unanswered,
)
from audit_core.models import (
    SeverityDecisionApplyResult,
    SeverityDecisionTask,
    SeverityDecisionTasks,
)
from audit_core.runner import log

PHASE = "7C-proposals"

#: Labels that are a GRADE. The ladder plus the off-ladder labels
#: `severity_triage` writes itself on Code4rena / CodeHawks / Sherlock.
GRADEABLE_LABELS: frozenset[str] = frozenset({
    "critical", "high", "medium", "low", "informational",
}) | OFF_LADDER_LABELS

#: Labels that are a VERDICT about the record rather than a grade, mapped to the
#: `recordKind` value that means the same thing. `TriagedFinding` already
#: carries `recordKind` and `duplicateOf`, and `mark_duplicates` sets them —
#: two representations of one state, one of them off-ladder, is what produced
#: 140 of the 192 errors a clean run raised against its own validator. (#3610)
VERDICT_LABELS: dict[str, str] = {
    "duplicate": "duplicate",
    "not-a-finding": "not-a-finding",
    "not a finding": "not-a-finding",
    "invalid-finding": "not-a-finding",
}

_SCHEMA_HINT: dict[str, str] = {
    "finalSeverity": "string: Critical | High | Medium | Low | Info",
    "justification": "string: why this grade, citing the signals / rubric",
    "overrides": "list[string]: (optional) what you overrode and why",
    # RETAINED duplicate, which is a different state from the closed one
    # `finalSeverity: "duplicate"` records. Setting the verdict was the only
    # handshake-reachable route, and it blanks the severity and drops the
    # record's evidence from the report entirely -- so "this is a real finding
    # AND it is the same bug as F-012, keep both in the table" was
    # unexpressible, and 19 clusters on the reported run lived in free-text
    # `overrides` strings. (#3672)
    "duplicateOf": (
        "string: (optional) the id of the PRIMARY finding this one duplicates. "
        "Keeps the record reportable and groups it under that primary; use "
        "finalSeverity 'duplicate' instead to CLOSE it"
    ),
}

_INSTRUCTIONS = (
    "Weigh the 7A prep + 7B calibration signals for this finding and propose a "
    "final severity with a written justification. Reconcile any divergence "
    "between the calibration suggestion and the platform rubric explicitly. "
    "Return a JSON object keyed by findingId, or a list of objects each "
    "carrying findingId; either may be wrapped under a \"proposals\" key. "
    "This is a proposal the auditor confirms. They own the accountable grade."
)


def schema_hint(platform: str = "") -> dict[str, str]:
    """The proposal schema, with `finalSeverity` from the PLATFORM's tiers.

    The hardcoded "Critical | High | Medium | Low | Info" offered a Low tier
    Code4rena does not have and omitted the QA label the framework itself
    writes there. (#3610)
    """
    from audit_core.severity_rubrics import tiers_for

    hint = dict(_SCHEMA_HINT)
    tiers = tiers_for(platform or "default")
    if tiers:
        hint["finalSeverity"] = (
            "string: " + " | ".join(tiers)
            + ". Or a record verdict rather than a grade: "
            + " | ".join(sorted(set(VERDICT_LABELS.values())))
            + ", which is written to recordKind and leaves severity blank"
        )
    return hint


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


#: What to say when there is nothing to weigh.
#:
#: `_INSTRUCTIONS` asks the agent to "weigh the 7A prep + 7B calibration
#: signals for this finding", and for a record that reached the graded ledger
#: by another route every one of those thirteen context fields is `None`. #3534
#: put the condition in a summary NOTE; the diagnostic has to travel with the
#: record, because the note is not what the agent reading this task sees.
#: (#3668)
_NO_SIGNALS_INSTRUCTIONS = (
    "No 7A prep or 7B calibration signals exist for this record: it reached "
    "the graded ledger without passing through them, so every prep and "
    "calibration field below is null. Grade it from the finding text in "
    "context.finding, and state in the justification that the calibration "
    "signals were unavailable rather than that they were weighed."
)

#: Ledger fields that make up "the finding text" an agent grades from.
_FINDING_TEXT_KEYS = ("description", "rootCause", "impact", "attackScenario")


def _finding_block(record: dict) -> dict:
    """The graded ledger's own text for a finding, redacted. Pure. (#3915)

    `_NO_SIGNALS_INSTRUCTIONS` told the agent to "grade it from the finding
    text itself", and the task carried no finding text: only the title, with
    every prep and calibration field null. So exactly the records with the
    least upstream evidence were graded from a title, or the agent went looking
    for the finding elsewhere. Carried on every task, not only the no-signals
    ones. The task file is read outside the framework, so the block passes the
    redaction guard.
    """
    from audit_core.redact import redact_obj

    poc = record.get("poc") if isinstance(record.get("poc"), dict) else {}
    block: dict = {k: str(record.get(k) or "") for k in _FINDING_TEXT_KEYS}
    block["poc"] = {
        "file": str(poc.get("file") or ""),
        "verified": poc.get("verified"),
        "status": str(record.get("pocStatus") or poc.get("status") or ""),
    }
    return redact_obj(block)


def prepare_severity_decision_tasks(
    severity_prep: dict,
    severity_calibration: dict,
    *,
    triaged_findings: dict | None = None,
    platform: str = "",
    output_dir: Path | None = None,
    repo: Path | None = None,
) -> dict:
    """Prepare severity-decision tasks (posture-B *prepare* step). Deterministic,
    no LLM call. Writes ``severity-decision-tasks.json`` when *output_dir* is
    given.

    *triaged_findings* is the artefact the *apply* half matches against. The two
    halves read different files -- prepare from severity-prep u
    severity-calibration, apply from triaged-findings.json -- so any record that
    reached the graded ledger by another route (a hand-added finding, a
    `pack_bridge` import, a 7C re-run over a different source) got no task and
    could never be graded through the documented handshake, while being fully
    addressable by a hand-written proposal. On the run that motivated this a real
    Critical was the 102nd record against 101 tasks. Its ids are unioned in, so
    "one task per finding" is one task per finding. (#3444)

    With the typed model on, each task also carries a pre-score (see
    :func:`prescore_tasks`); *repo* lets it read the finding's function body.
    (#3800)
    """
    prep = _index(severity_prep)
    cal = _index(severity_calibration)
    graded = _index(triaged_findings or {})

    tasks: list[SeverityDecisionTask] = []
    extra = [k for k in graded if k not in prep and k not in cal]
    for fid in (list(prep.keys())
                + [k for k in cal if k not in prep]
                + extra):
        p = prep.get(fid, {})
        c = cal.get(fid, {})
        g = graded.get(fid, {})
        tasks.append(SeverityDecisionTask(
            findingId=fid,
            title=str(p.get("title") or c.get("title") or g.get("title") or ""),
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
                    "chainDetection": c.get("chainDetection"),
                    "conditionAnnotation": c.get("conditionAnnotation"),
                    "designVsImpl": c.get("designVsImpl"),
                    "calibrationWarnings": c.get("calibrationWarnings"),
                },
                "finding": _finding_block(g),
            },
            instructions=(
                _INSTRUCTIONS if (p or c) else _NO_SIGNALS_INSTRUCTIONS
            ),
        ))

    note = (
        f"{len(tasks)} severity decision(s) prepared for the connected agent"
        if tasks else
        "no findings in severity-prep / severity-calibration. Run 7A and 7B first"
    )
    if extra:
        note += (
            f". {len(extra)} of them ({', '.join(extra[:8])}"
            f"{'...' if len(extra) > 8 else ''}) appear only in "
            f"triaged-findings.json, not in the 7A/7B artefacts: they reached "
            f"the graded ledger by another route and carry no prep or "
            f"calibration context"
        )
    _log(note)
    tasks = prescore_tasks(tasks, prep, cal, graded, platform=platform,
                           output_dir=output_dir, repo=repo)
    result = SeverityDecisionTasks(
        tasks=tasks, taskCount=len(tasks),
        schemaHint=schema_hint(platform), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "severity-decision-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


def prescore_tasks(tasks: list[SeverityDecisionTask], prep: dict[str, dict],
                   cal: dict[str, dict], graded: dict[str, dict], *, platform: str,
                   output_dir: Path | None, repo: Path | None) -> list[SeverityDecisionTask]:
    """Pre-score each task with a Choice over the platform's tiers. (#3800)

    Every task opened with the same priority, so the agent could not start
    with the uncertain ones. With the typed model on, each task carries
    ``proposedSeverity`` (the most probable tier, or ``unknown`` below the
    threshold) and ``tierProbabilities``, and the list is ordered so the least
    confident come first (an unscored task counts as the least confident).
    ``proposedDuplicateOf`` is carried from the 7C record's own proposal
    (7.12), not asked again.

    It is a pre-score, not a grade: ``justification`` stays the agent's, and
    ``apply_severity_decisions`` writes ``finalSeverity`` only from the agent's
    answer. Without a key the tasks are returned unchanged, in order.
    """
    from audit_core.phases.p7_severity_triage import jev_signals as js7
    from audit_core.severity_rubrics import tiers_for

    tiers = tiers_for(platform or "default")

    def build() -> list[js7.Request]:
        reqs: list[js7.Request] = []
        for i, t in enumerate(tasks):
            fid = t.findingId
            record = {**prep.get(fid, {}), **cal.get(fid, {}), **graded.get(fid, {}),
                      "id": fid, "title": t.title}
            signals = {k: v for k, v in (t.context or {}).items()
                       if k in ("prep", "calibration")}
            state, qs = js7.severity_request(repo, record, tiers=tiers,
                                             signals=signals, platform=platform)
            reqs.append((fid, state, qs,
                         {"severity": f"{js7.TASKS_ARTIFACT}#tasks[{i}].proposedSeverity"}))
        return reqs

    asked = js7.ask_requests(output_dir, builder=build) if tiers and tasks else None
    for t in tasks:
        g = graded.get(t.findingId) or {}
        if g.get("proposedDuplicateOf"):
            t.proposedDuplicateOf = str(g["proposedDuplicateOf"])
            rec = (g.get("jev") or {}).get("proposedDuplicateOf")
            if isinstance(rec, dict):
                t.jev["proposedDuplicateOf"] = dict(rec)
        ans = asked.of(t.findingId).get("severity") if asked else None
        if ans is None:
            continue
        picked = js7.confident_label(ans, js7.SEVERITY_TAU)
        t.proposedSeverity = picked or "unknown"
        t.tierProbabilities = {k: round(v, 4) for k, v in ans.probabilities.items()}
        heuristic = str((cal.get(t.findingId) or {}).get("severitySuggestion") or "")
        js7.stamp(t.jev, "proposedSeverity", ans, heuristic=heuristic,
                  applied=picked is not None, answer=t.proposedSeverity)
    if not asked or not asked.answers:
        return tasks

    def certainty(t: SeverityDecisionTask) -> float:
        return max(t.tierProbabilities.values()) if t.tierProbabilities else -1.0

    return sorted(tasks, key=certainty)


#: Wrapper keys a caller plausibly reaches for. Only `proposals` was unwrapped,
#: and the others fell through to the id-map branch where the single key mapped
#: to a LIST, failed the `isinstance(v, dict)` guard, and was dropped -- so the
#: apply loop ran zero times and the result read `applied: 0, skipped: 0` with
#: no diagnostic. A run that graded nothing looked exactly like a run with
#: nothing to grade. (#3445)
_PROPOSAL_WRAPPERS: tuple[str, ...] = (
    "proposals", "decisions", "findings", "tasks", "items", "results",
)

ACCEPTED_PROPOSAL_SHAPES = (
    'a JSON object keyed by findingId ({"CAND-001": {"finalSeverity": ...}}), '
    'a list of objects each carrying findingId or id, or either of those under '
    'a "proposals" / "decisions" / "findings" / "tasks" key'
)


def _normalise(proposals: object) -> dict[str, dict]:
    """Proposals in any accepted shape as ``{findingId: fields}``.

    Raises ``ValueError`` when a NON-EMPTY input parses to nothing: an
    unrecognised wrapper used to be indistinguishable from an empty input, and
    the caller's only signal was a clean zero. (#3445)
    """
    raw = proposals
    if isinstance(proposals, dict):
        for key in _PROPOSAL_WRAPPERS:
            if key in proposals:
                proposals = proposals[key]
                break

    out: dict[str, dict] = {}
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

    # Emptiness is judged on the UNWRAPPED value, so an explicit
    # `{"proposals": []}` stays a clean "nothing to apply" while an
    # unrecognised wrapper (which never unwraps) raises.
    if not out and proposals:
        keys = (", ".join(sorted(str(k) for k in raw))
                if isinstance(raw, dict) else f"a {type(raw).__name__}")
        raise ValueError(
            f"no severity proposals could be read from the supplied payload "
            f"({keys}). Accepted shapes: {ACCEPTED_PROPOSAL_SHAPES}. Applying "
            f"nothing and reporting success would be indistinguishable from "
            f"having nothing to apply"
        )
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
        "triaged-findings.json has no finding records: run severity_triage (7C) "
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
        correction = str(fields.get("correctionReason") or "").strip()
        if f.get("finalSeverity") and not correction:
            skipped.append({
                "findingId": fid,
                "refused": True,
                "reason": (
                    "finalSeverity already set by auditor, and this proposal "
                    "carries no correctionReason. Your changes were NOT "
                    "written. Re-submit with correctionReason to record a "
                    "correction with provenance"
                ),
            })
            continue
        set_keys: list[str] = []
        for key in ("finalSeverity", "justification", "overrides",
                    "duplicateOf"):
            if not fields.get(key):
                continue
            if f.get(key) and not correction:
                skipped.append({"findingId": fid, "field": key,
                                "refused": True,
                                "reason": (
                                    "already set by auditor and no "
                                    "correctionReason was supplied; NOT written"
                                )})
                continue
            if f.get(key) and f[key] != fields[key]:
                # Correction with provenance, not silent overwrite. The prior
                # text is kept, so the accountability the write-once guard
                # exists for survives. (#3491)
                history = f.setdefault("justificationHistory", [])
                if isinstance(history, list):
                    history.append({
                        "field": key,
                        "supersededText": f[key],
                        "correctionReason": correction,
                        "supersededBy": str(fields.get("supersedes") or fid),
                    })
            f[key] = fields[key]
            set_keys.append(key)
        # Write the accepted grade into `severity` as well, folded to the
        # ladder. Leaving the pre-calibration value beside the calibrated one
        # is the state that makes every direct reader wrong: on a 102-record
        # run the two fields disagreed on 38, and the six p5-derived records
        # kept `severity: "undetermined"` next to a Critical/High
        # `finalSeverity` -- which the SARIF export then shipped as `note` with
        # no security-severity. `models.effective_severity` resolves the
        # precedence for consumers that ask; this stops the contradiction
        # existing in the first place. (#3446)
        if "finalSeverity" in set_keys:
            graded = canonical_severity(str(f.get("finalSeverity") or ""))
            verdict = VERDICT_LABELS.get(graded, "")
            if verdict:
                # `duplicate` and `not-a-finding` are VERDICTS about a record,
                # not tiers, and `TriagedFinding` already carries `recordKind`
                # and `duplicateOf` for exactly that. They reached `severity`
                # only because this apply path accepted any string — 140 of the
                # 192 errors a clean Code4rena run raised against its own
                # validator were two representations of one state, one of them
                # off-ladder. Route them to the field that means it. (#3610)
                f["recordKind"] = verdict
                f["severity"] = ""
                set_keys.extend(["recordKind", "severity"])
            elif graded and graded not in GRADEABLE_LABELS:
                # `add_finding` raises on an unmatched label and names the
                # accepted set; this writer of the same field accepted anything.
                # Two writers, one strict and one entirely permissive, is how a
                # value that appears nowhere in `src/` reached the artefact.
                raise ValueError(
                    f"finalSeverity {f.get('finalSeverity')!r} for {fid} is not "
                    f"a severity. Accepted: "
                    + ", ".join(sorted(GRADEABLE_LABELS))
                    + "; or a record verdict: "
                    + ", ".join(sorted(VERDICT_LABELS)))
            elif graded:
                f["severity"] = graded
                set_keys.append("severity")
        if set_keys:
            applied.append({"findingId": fid, "setKeys": set_keys,
                            "finalSeverity": f.get("finalSeverity", "")})

    # "no change requested" and "changes requested and REFUSED" are different
    # outcomes, and `applied: 0, skipped: 6` read as the first. The pipeline is
    # designed so later phases refute earlier conclusions -- p4 has a refutation
    # lane, p6 validates or retracts, p5 disputes properties the fuzzers thought
    # held -- so a p6 correction reaching p7 is the intended direction, and a
    # refusal that reads like a no-op sends the operator to p8 believing it
    # landed. On the reported run the retracted prose ("zero capital", and a
    # hedge conceding a proven High might be QA) would have shipped to the
    # client report. (#3491)
    refused = [s for s in skipped if s.get("refused")]
    notes = (f"applied {len(applied)} severity decision(s); "
             f"{len(skipped)} skipped")
    if refused:
        notes += (
            f". WARNING: {len(refused)} of those were REFUSED, not no-ops -- "
            f"a correction was requested and discarded. Re-submit with "
            f"correctionReason to record it with provenance"
        )
    tasks = task_count(output_dir, "severity-decision-tasks.json")
    left = unanswered(tasks, len(props))
    reconciled = reconciliation_note(
        tasks, len(props), noun="severity-decision task", subject="finding")
    if reconciled:
        notes += f". {reconciled}"
    _log(notes)
    result = SeverityDecisionApplyResult(
        taskCount=tasks, unansweredCount=left,
        applied=applied, skipped=skipped, appliedCount=len(applied),
        refusedCount=len(refused), notes=notes,
        proposals=props,
    )
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(
            output_dir / "triaged-findings.json",
            json.dumps(triaged_findings, indent=2) + "\n"
        )
        atomic_write_text(
            output_dir / "severity-decisions-applied.json",
            json.dumps(result.to_dict(), indent=2) + "\n"
        )
    return {"triagedFindings": triaged_findings, "apply": result.to_dict()}
