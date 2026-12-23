"""Phase 9 — root-cause fix-verdict proposals via an MCP prepare/apply handshake.

Whether a fix addresses the *root cause* or only masks the *symptom* is a
judgment call; today it is approximated by a line-distance proxy
(``rootCauseAddressed``). This pass lets a connected **MCP client's model** judge
each fix — without the framework ever calling an LLM API (posture B).

1. :func:`prepare_rootcause_verdict_tasks` — one task per fixed finding carrying
   the fix diff (``git show`` of the fix commit), the finding's ``rootCause``
   (from triaged-findings), and the PoC re-run result
   (``exploit-still-works | exploit-neutralised | not-runnable``). No LLM call.
2. The agent judges each fix.
3. :func:`apply_rootcause_verdicts` — records ``{rootCauseVerdict, rationale}``
   per finding in a durable ``rootcause-verdicts.json`` overlay (never
   overwriting an existing verdict), as corroborating evidence the auditor uses
   when finalising remediation statuses. It never auto-accepts a fix.

The verdict is *evidence*, not a verdict on the engagement: the accountable
accept/reject on a contested fix stays with the auditor.
"""

from __future__ import annotations

import json
from pathlib import Path

from audit_core import jev
from audit_core.artifact_io import atomic_write_text, write_text
from audit_core.models import (
    RootCauseVerdictApplyResult,
    RootCauseVerdictTask,
    RootCauseVerdictTasks,
)
from audit_core.phases.p9_remediation.manual_remediation import (
    normalise_fix_status,
)
from audit_core.phases.p9_remediation.semi_automated_remediation import _fix_diff
from audit_core.runner import log

PHASE = "9-fix-verdict"

_SCHEMA_HINT: dict[str, str] = {
    "rootCauseVerdict": "one of: fixed-root-cause | symptom-only | new-issue",
    "rootCauseRationale": "string: why, citing the diff vs the root cause",
}

_INSTRUCTIONS = (
    "Judge whether this fix addresses the finding's root cause or only masks the "
    "symptom (or introduces a new issue). Weigh the diff against the stated "
    "rootCause and the PoC re-run result. Return a JSON object keyed by "
    "findingId with rootCauseVerdict + rootCauseRationale. This is corroborating "
    "evidence for the auditor's accept/reject. It does not decide it."
)

# Fix statuses that carry a commit worth reviewing (post-normalisation).
_REVIEWABLE = {"fix-identified", "fix-referenced"}


def _log(msg: str) -> None:
    log(PHASE, msg)


def _root_cause_index(triaged_findings: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for f in (triaged_findings.get("findings") or []):
        if isinstance(f, dict):
            fid = str(f.get("id") or f.get("findingId") or "")
            if fid:
                out[fid] = str(f.get("rootCause", ""))
    return out


def prepare_rootcause_verdict_tasks(
    remediation: dict,
    triaged_findings: dict,
    *,
    repo: Path,
    skip_tools: bool = False,
    output_dir: Path | None = None,
) -> dict:
    """Prepare fix-review tasks (posture-B *prepare* step). Deterministic — no
    LLM call. Computes each fix diff via ``git show`` (empty offline / no repo).
    Writes ``rootcause-verdict-tasks.json`` when *output_dir* is given."""
    root_causes = _root_cause_index(triaged_findings)
    fixes = remediation.get("fixes") or []

    tasks: list[RootCauseVerdictTask] = []
    for fix in fixes:
        if not isinstance(fix, dict):
            continue
        # Normalise the documented legacy spellings first: three of the four
        # map to `fix-identified`, i.e. 9C treats them as reviewable fixes
        # carrying a commit, but the raw string missed `_REVIEWABLE` and they
        # were dropped — so the fix marked most confidently complete got no
        # independent root-cause review. (#2237, #1230)
        norm_status, _root_cause = normalise_fix_status(fix.get("status") or "")
        if norm_status not in _REVIEWABLE:
            continue
        fid = str(fix.get("findingId", ""))
        commit = str(fix.get("commitHash", ""))
        diff = _fix_diff(repo, commit, skip_tools=skip_tools)
        tasks.append(RootCauseVerdictTask(
            findingId=fid,
            commitHash=commit,
            targetFields=["rootCauseVerdict", "rootCauseRationale"],
            context={
                "diff": diff,
                "diffAvailable": bool(diff),
                "rootCause": root_causes.get(fid, ""),
                "pocResult": fix.get("pocResult", ""),
                "status": fix.get("status", ""),
                "rootCauseAddressedProxy": fix.get("rootCauseAddressed"),
            },
            instructions=_INSTRUCTIONS,
        ))

    if tasks and jev.enabled():
        _jev_prefill(tasks, triaged_findings, repo, output_dir)

    note = (
        f"{len(tasks)} fix(es) prepared for root-cause review"
        if tasks else "no reviewable fixes (fix-identified/-referenced) in "
                      "remediation.json"
    )
    _log(note)
    result = RootCauseVerdictTasks(
        tasks=tasks, taskCount=len(tasks), schemaHint=dict(_SCHEMA_HINT), notes=note,
    )
    if output_dir is not None:
        out = output_dir / "rootcause-verdict-tasks.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        atomic_write_text(out, json.dumps(result.to_dict(), indent=2) + "\n")
    return result.to_dict()


# ── typed-decision model: pre-fill the verdict (#3813) ─────────────────────
#
# The module docstring's line-distance proxy is still all 9C reads unless the
# agent fills every task. With the model on, each task is asked one Choice
# over the overlay's own three verdicts, from the fix diff, the root cause, the
# PoC re-run result and the fixed function. The answer pre-fills the TASK
# (`tasks[].jev.rootCauseVerdict`, with the distribution as the proposed
# rationale) for the agent to confirm; it is never written into
# `rootcause-verdicts.json`, so an agent's verdict is never overwritten and the
# agent can still record one where the model already answered. 9C reads the
# pre-fill as a ladder input (`derive_statuses`, #3813).


def _jev_prefill(
    tasks: list[RootCauseVerdictTask],
    triaged_findings: dict,
    repo: Path,
    output_dir: Path | None,
) -> None:
    from audit_core.phases.p9_remediation import jev_p9

    records: dict[str, dict] = {}
    for f in triaged_findings.get("findings") or []:
        if isinstance(f, dict):
            fid = str(f.get("id") or f.get("findingId") or "")
            if fid and fid not in records:
                records[fid] = f
    requests = []
    for t in tasks:
        finding = records.get(t.findingId) or {"id": t.findingId,
                                               "rootCause": t.context.get("rootCause", "")}
        state = jev_p9.locus_state(repo, finding, {
            "diff": jev_p9.production_diff(str(t.context.get("diff") or "")),
            "rootCause": t.context.get("rootCause", ""),
            "pocResult": t.context.get("pocResult", ""),
        })
        requests.append((state, {"rootCauseVerdict": jev_p9.ROOT_CAUSE_VERDICT},
                         f"{jev_p9.P9}/rootcause-verdict-tasks.json#tasks"
                         f"[findingId={t.findingId}].rootCauseVerdict"))
    results = jev.ask_many(requests, output_dir=output_dir, phase=jev_p9.PHASE)
    for t, r in zip(tasks, results, strict=True):
        a = r.get("rootCauseVerdict")
        if a is None:
            continue
        t.jev["rootCauseVerdict"] = a.record(
            heuristicValue=t.context.get("rootCauseAddressedProxy"),
            label=jev.choice_label(a),
            rootCauseRationale=jev_p9.distribution_text(a))


def rootcause_prefill(tasks_payload: dict | None) -> dict[str, dict]:
    """``{findingId: record}`` from a ``rootcause-verdict-tasks.json`` payload."""
    out: dict[str, dict] = {}
    for t in (tasks_payload or {}).get("tasks") or []:
        if not isinstance(t, dict):
            continue
        rec = (t.get("jev") or {}).get("rootCauseVerdict")
        if isinstance(rec, dict) and t.get("findingId"):
            out[str(t["findingId"])] = rec
    return out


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


_VALID_VERDICTS = {"fixed-root-cause", "symptom-only", "new-issue"}


def _refuse_to_overwrite(path: Path, text: str, reason: str) -> ValueError:
    """Back the corrupt overlay up to ``rootcause-verdicts.corrupt.json`` and build a
    ``ValueError`` refusing to overwrite it.

    The MCP/CLI apply wrappers (``_write_and_return`` / ``_emit``) write this
    function's *return value* straight back to ``path`` — so merely *returning* a
    degraded result still lets the caller clobber the corrupt original and discard
    every previously recorded verdict. Only *raising* aborts that write-back.
    Backing the bytes up first makes the loss visible and recoverable rather than
    silent. (#1761; mirrors Phase 4 ``manual_findings._refuse_to_overwrite`` /
    #1082 / #1923.)
    """
    backup = path.with_name("rootcause-verdicts.corrupt.json")
    try:
        write_text(backup, text)
    except OSError:
        backup = None  # type: ignore[assignment]
    _log(
        f"{path.name} is corrupt ({reason}); "
        + (f"backed it up to {backup.name} and " if backup else "")
        + "refused to overwrite it"
    )
    return ValueError(
        f"{path} {reason}; "
        + (f"backed it up to {backup} and " if backup else "")
        + "refusing to overwrite it. Restore or fix the file, then retry."
    )


def apply_rootcause_verdicts(
    proposals: object,
    *,
    output_dir: Path,
) -> dict:
    """Apply agent fix-review verdicts (posture-B *apply* step).

    Merges ``{findingId: {rootCauseVerdict, rootCauseRationale}}`` into a durable
    ``rootcause-verdicts.json`` overlay, never overwriting an existing verdict.
    The overlay is corroborating evidence for the auditor's remediation
    statuses; it does not change the derived accept/reject.

    If the existing overlay is corrupt (invalid JSON, or a valid-but-non-object
    top level such as a bare ``[]``) this *raises* ``ValueError`` after backing the
    file up — it never returns a degraded result, because the MCP/CLI wrapper
    writes this function's return value straight back and would otherwise clobber
    the corrupt original, losing every prior verdict. Malformed *proposals*
    (``None``/non-list/non-dict rows) are coerced away and never crash.
    """
    props = _normalise(proposals)

    # Merge onto any existing overlay, preserving verdicts already recorded.
    overlay_path = output_dir / "rootcause-verdicts.json"
    existing: dict[str, dict] = {}
    if overlay_path.exists():
        try:
            raw_overlay = overlay_path.read_text()
        except OSError:
            # Missing / unreadable file — a normal first run starts fresh.
            existing = {}
        else:
            # A corrupt durable overlay must NOT be silently emptied and
            # overwritten — that would discard every previously recorded verdict.
            # Backing it up and RAISING (not merely returning a degraded result)
            # is the only thing that aborts the caller's unconditional
            # write-back; see _refuse_to_overwrite. (#1761)
            try:
                prior = json.loads(raw_overlay)
            except json.JSONDecodeError as exc:
                raise _refuse_to_overwrite(
                    overlay_path, raw_overlay, f"is not valid JSON ({exc})",
                ) from exc
            if not isinstance(prior, dict):
                raise _refuse_to_overwrite(
                    overlay_path, raw_overlay,
                    f"top-level JSON is a {type(prior).__name__}, not an object",
                )
            prior_verdicts = prior.get("verdicts")
            if not isinstance(prior_verdicts, list):
                # A malformed (non-list) ``verdicts`` carries nothing recoverable;
                # treat it as no prior verdicts rather than crashing on iteration.
                prior_verdicts = []
            for v in prior_verdicts:
                if isinstance(v, dict) and v.get("findingId"):
                    existing[str(v["findingId"])] = v

    verdicts: list[dict] = []
    skipped: list[dict] = []
    for fid, fields in props.items():
        if fid in existing:
            skipped.append({"findingId": fid, "reason": "verdict already recorded"})
            continue
        verdict = str(fields.get("rootCauseVerdict", ""))
        if verdict not in _VALID_VERDICTS:
            skipped.append({"findingId": fid,
                            "reason": f"invalid verdict {verdict!r}"})
            continue
        existing[fid] = {
            "findingId": fid,
            "rootCauseVerdict": verdict,
            "rootCauseRationale": str(fields.get("rootCauseRationale", "")),
        }
        verdicts.append(existing[fid])

    all_verdicts = list(existing.values())
    notes = (f"recorded {len(verdicts)} new fix verdict(s); "
             f"{len(skipped)} skipped; {len(all_verdicts)} total")
    _log(notes)
    # The durable overlay carries every recorded verdict (for the auditor / a
    # downstream status pass) plus this run's audit (skipped, new count).
    overlay = RootCauseVerdictApplyResult(
        verdicts=all_verdicts, skipped=skipped, appliedCount=len(verdicts),
        notes=notes,
    ).to_dict()
    output_dir.mkdir(parents=True, exist_ok=True)
    atomic_write_text(overlay_path, json.dumps(overlay, indent=2) + "\n")
    # Audit trail: persist this run's raw input proposals alongside the applied
    # result, matching the sibling apply passes (author/findings/severity/report)
    # so a rejected/invalid verdict's original content stays recoverable.
    atomic_write_text(
        output_dir / "rootcause-verdicts-applied.json",
        json.dumps({**overlay, "proposals": props}, indent=2) + "\n"
    )
    return overlay
