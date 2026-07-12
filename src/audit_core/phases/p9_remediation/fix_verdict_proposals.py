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

from audit_core.models import (
    RootCauseVerdictApplyResult,
    RootCauseVerdictTask,
    RootCauseVerdictTasks,
)
from audit_core.phases.p9_remediation.semi_automated_remediation import _fix_diff
from audit_core.runner import log

PHASE = "9-fix-verdict"

_SCHEMA_HINT: dict[str, str] = {
    "rootCauseVerdict": "one of: fixed-root-cause | symptom-only | new-issue",
    "rootCauseRationale": "string — why, citing the diff vs the root cause",
}

_INSTRUCTIONS = (
    "Judge whether this fix addresses the finding's root cause or only masks the "
    "symptom (or introduces a new issue). Weigh the diff against the stated "
    "rootCause and the PoC re-run result. Return a JSON object keyed by "
    "findingId with rootCauseVerdict + rootCauseRationale. This is corroborating "
    "evidence for the auditor's accept/reject — it does not decide it."
)

# Fix statuses that carry a commit worth reviewing.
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
        if fix.get("status") not in _REVIEWABLE:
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


_VALID_VERDICTS = {"fixed-root-cause", "symptom-only", "new-issue"}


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
            try:
                prior = json.loads(raw_overlay)
            except json.JSONDecodeError:
                # A corrupt durable overlay must NOT be silently emptied and
                # overwritten — that would discard every previously recorded
                # verdict. Preserve it (backed up aside) and degrade without
                # clobbering the original.
                backup_path = output_dir / "rootcause-verdicts.corrupt.json"
                backup_path.write_text(raw_overlay)
                notes = (
                    "existing rootcause-verdicts.json is corrupt (not valid "
                    f"JSON); backed up to {backup_path.name} and refused to "
                    "overwrite it — recorded no new verdicts. Repair or remove "
                    "the overlay, then re-run."
                )
                _log(notes)
                return RootCauseVerdictApplyResult(
                    verdicts=[], skipped=[], appliedCount=0, notes=notes,
                ).to_dict()
            for v in (prior.get("verdicts") or []):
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
    overlay_path.write_text(json.dumps(overlay, indent=2) + "\n")
    # Audit trail: persist this run's raw input proposals alongside the applied
    # result, matching the sibling apply passes (author/findings/severity/report)
    # so a rejected/invalid verdict's original content stays recoverable.
    (output_dir / "rootcause-verdicts-applied.json").write_text(
        json.dumps({**overlay, "proposals": props}, indent=2) + "\n"
    )
    return overlay
