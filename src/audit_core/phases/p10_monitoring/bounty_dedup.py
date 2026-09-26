"""Phase 10.13 — deduplicate incoming bounty submissions against the audit. (#3898, #1235)

The bug-bounty record promised a dedup source (``report.json +
remediation.json``) and 10C seeds ``submissionsTriaged`` with the audited
findings as a known-issue baseline (#1252), but nothing ever compared an
incoming submission with that baseline: a submission that restates a reported
finding in other words had to be matched by hand against the whole list.

This is the minimal version the issue asks for, in two halves:

* **Deterministic candidates** (:func:`heuristic_candidates`): every audited
  finding scored against the submission by word overlap over title,
  description and root cause, plus a bonus when both name the same file or
  function. Pure. It orders the candidate list and is kept on every pair as
  ``heuristicScore``; it never decides a duplicate on its own.
* **The typed judgement** (10.13): one request per submission, a Noul per
  candidate finding, "is this submission a duplicate of finding F?". Each pair
  carries its probability and decision id, ordered by probability, for the
  agent to confirm. Nothing here sets a submission's status: a model answer
  is a ranking signal, and paying or rejecting a bounty is the program's call.

The submission text goes through the redaction guard before it is sent (the
Jev client redacts every state), so a secret pasted into a report never
reaches the model. Without ``TYPESAFE_API_KEY`` the artefact records the
``skippedReason`` and carries no dedup record; the deterministic candidates
are still listed, labelled as heuristic, so the agent's manual comparison
starts from a ranked list instead of the whole report.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from audit_core.artifact_io import atomic_write_text
from audit_core.runner import log

PHASE = "10.13"

_WORD_RE = re.compile(r"[a-z][a-z0-9_]{2,}")
_STOP = frozenset({
    "the", "and", "for", "that", "this", "with", "from", "can", "are", "not", "its",
    "into", "when", "which", "will", "any", "all", "has", "have", "been", "was",
    "function", "contract", "user", "users", "attacker", "allows", "because",
})
_TEXT_KEYS = ("title", "description", "rootCause", "impact", "summary", "details")


def _words(rec: dict) -> set[str]:
    blob = " ".join(str(rec.get(k) or "") for k in _TEXT_KEYS).lower()
    return {w for w in _WORD_RE.findall(blob) if w not in _STOP}


def _loci(rec: dict) -> set[str]:
    out: set[str] = set()
    for k in ("file", "affectedCode", "location", "locus", "contract", "function"):
        v = str(rec.get(k) or "").strip()
        if not v:
            continue
        v = v.split(":")[0].split("#")[0]
        stem = v.replace("\\", "/").rsplit("/", 1)[-1].split(".")[0].lower()
        if stem:
            out.add(stem)
    return out


def heuristic_score(submission: dict, finding: dict) -> float:
    """Word overlap (Jaccard) plus 0.25 for a shared file / function. Pure."""
    a, b = _words(submission), _words(finding)
    score = len(a & b) / len(a | b) if a and b else 0.0
    if _loci(submission) & _loci(finding):
        score += 0.25
    return round(score, 4)


def _sid(sub: dict, i: int) -> str:
    return str(sub.get("id") or sub.get("submissionId") or f"SUB-{i + 1}")


def _fid(f: dict, i: int) -> str:
    return str(f.get("id") or f.get("findingId") or f.get("title") or f"F-{i + 1}")


def heuristic_candidates(submission: dict, findings: list[dict],
                         top_k: int | None = None) -> list[tuple[str, float, dict]]:
    """``(finding id, score, finding)``, best first, ties by report order. Pure."""
    scored = [(_fid(f, i), heuristic_score(submission, f), i, f)
              for i, f in enumerate(findings) if isinstance(f, dict)]
    scored.sort(key=lambda t: (-t[1], t[2]))
    rows = [(fid, sc, f) for fid, sc, _i, f in scored]
    return rows[:top_k] if top_k else rows


def build_bounty_dedup(
    submissions: list[dict],
    findings: list[dict],
    answers: dict[str, dict[str, Any]] | None,
    *,
    skipped_reason: str = "",
    top_k: int = 12,
) -> dict:
    """The ``bounty-dedup.json`` payload. Pure.

    *answers* maps a submission id to ``{"dup:<finding id>": Noul}``. A
    submission the model did not answer gets no record.
    """
    from audit_core.phases.p10_monitoring import jev_signals as _js

    subs = [(i, s) for i, s in enumerate(submissions) if isinstance(s, dict)]
    heuristic = {
        _sid(s, i): heuristic_candidates(s, findings, top_k) for i, s in subs
    }
    records: list[dict] = []
    for i, s in subs:
        sid = _sid(s, i)
        a = (answers or {}).get(sid)
        if not a:
            continue
        pairs = []
        for fid, sc, _f in heuristic[sid]:
            ans = a.get(f"dup:{fid}")
            if ans is None:
                continue
            pairs.append({
                "finding": fid,
                "probableDuplicate": float(ans.value) >= _js.DUPLICATE_TAU,
                "heuristicScore": sc,
                **ans.provenance(),
            })
        pairs.sort(key=lambda r: (-r.get("jevProbability", 0.0), r["finding"]))
        records.append({
            "submission": sid,
            "pairs": pairs,
            "topMatch": pairs[0]["finding"] if pairs and pairs[0]["probableDuplicate"] else "",
            "note": ("a ranking for the agent to confirm; the submission's status is "
                     "not set here"),
        })
    out: dict[str, Any] = {
        "status": "run" if records else "skipped",
        "skippedReason": "" if records else (skipped_reason or (
            "Jev did not answer for any submission, so there is no dedup record")),
        "threshold": _js.DUPLICATE_TAU,
        "submissions": len(subs),
        "findings": len([f for f in findings if isinstance(f, dict)]),
        "records": records,
        "heuristicCandidates": [
            {"submission": sid, "candidates": [
                {"finding": fid, "heuristicScore": sc} for fid, sc, _f in rows if sc > 0]}
            for sid, rows in heuristic.items()
        ],
    }
    return out


def run_bounty_dedup(
    submissions: list[dict],
    report: dict | None,
    *,
    repo: Path | None = None,
    output_dir: Path | None = None,
) -> dict:
    """Rank each submission's audited-finding duplicates and write the artefact."""
    from audit_core.phases.p10_monitoring import jev_signals as _js

    findings = [f for f in ((report or {}).get("findings") or []) if isinstance(f, dict)]
    subs = [s for s in submissions if isinstance(s, dict)]
    reqs = []
    for i, s in enumerate(subs):
        cands = [(fid, f) for fid, _sc, f in heuristic_candidates(
            s, findings, _js.MAX_DEDUP_CANDIDATES)]
        sub_state = {k: s.get(k) for k in (*_TEXT_KEYS, "file", "function", "contract",
                                             "affectedCode", "severity") if s.get(k)}
        reqs.append((_sid(s, i), sub_state, cands))
    with _js.session(output_dir) as js:
        asked = _js.ask_dedup(js, reqs, repo=repo)
        reason = asked.skippedReason
    result = build_bounty_dedup(subs, findings, asked.answers, skipped_reason=reason,
                                top_k=_js.MAX_DEDUP_CANDIDATES)
    log(PHASE, f"bounty dedup: {len(result['records'])} of {len(subs)} submission(s) ranked"
               + (f" ({result['skippedReason']})" if result["skippedReason"] else ""))
    if output_dir is not None:
        output_dir.mkdir(parents=True, exist_ok=True)
        atomic_write_text(output_dir / "bounty-dedup.json",
                          json.dumps(result, indent=2) + "\n")
    return result
