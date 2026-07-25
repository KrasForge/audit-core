"""
Phase 4C — Manual Findings Collection (Human-in-the-Loop)

Accepts structured findings from the auditor (via MCP tools or CLI) and
persists them to the four Phase 4 output artifacts:

  - findings.json          — confirmed findings from all 14 review lanes
  - suspicious-sites.json  — not-yet-confirmed code locations for further testing
  - exploit-candidates.json — findings promoted for Phase 6 PoC construction
  - untested-invariants.json — invariants needing Phase 5 dynamic testing

Each function loads the existing artifact (if any), merges the new entry,
and writes back.  IDs are auto-generated when omitted.
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, fields
from pathlib import Path

from audit_core.models import (
    Finding,
    ManualFindings,
    ReviewExploitCandidate,
    ReviewExploitCandidates,
    SuspiciousSite,
    SuspiciousSites,
    UntestedInvariant,
    UntestedInvariants,
)

PHASE = "4C"


# ── helpers ─────────────────────────────────────────────────────────────


def _refuse_to_overwrite(path: Path, text: str, reason: str) -> ValueError:
    """Back ``path`` up to ``<name>.corrupt`` and build a ``ValueError`` refusing
    to overwrite it.

    Shared by the two corruption cases in :func:`_load` — a JSON decode error and a
    valid-but-non-object top-level value (e.g. a bare ``[]``) — either of which
    would otherwise let the next ``add_*`` rebuild from empty and ``_save`` clobber
    every prior confirmed finding. Backing the bytes up makes the loss visible and
    recoverable rather than silent. (#1082 / #1923)
    """
    backup = path.with_name(path.name + ".corrupt")
    try:
        backup.write_text(text)
    except OSError:
        backup = None  # type: ignore[assignment]
    return ValueError(
        f"{path} {reason}; "
        + (f"backed it up to {backup} and " if backup else "")
        + "refusing to overwrite it. Restore or fix the file, then retry."
    )


def _load(path: Path) -> dict:
    """Load a JSON *object* file, returning ``{}`` only when it does not exist.

    Corruption is never swallowed: findings.json is the auditor's work product, and
    silently returning ``{}`` would make the next ``add_*`` rebuild from empty and
    ``_save`` overwrite every prior confirmed finding. Both a decode error and a
    valid-but-non-object top level (e.g. a top-level ``[]``, which would otherwise
    crash the caller with a raw ``AttributeError`` on ``raw.get(...)``) are treated
    as corruption: back the file up and raise. (#1082 / #1923)
    """
    if not path.exists():
        return {}
    text = path.read_text()  # OSError propagates — never silently drop data
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise _refuse_to_overwrite(path, text, f"is not valid JSON ({exc})") from exc
    if not isinstance(data, dict):
        raise _refuse_to_overwrite(
            path, text, f"top-level JSON is a {type(data).__name__}, not an object",
        )
    return data


def _save(path: Path, data: dict) -> None:
    """Persist ``data`` atomically.

    Write a sibling temp file, flush+fsync, then ``os.replace()`` (atomic on both
    POSIX and Windows). A crash mid-write can only leave the *temp* file partial —
    the prior artifact (the auditor's work product) is replaced whole or not at
    all, never truncated in place as ``path.write_text`` would. (#1923)
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(data, indent=2) + "\n"
    tmp = path.with_name(f".{path.name}.tmp.{os.getpid()}")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        # os.replace consumes tmp on success; on a failed write clean up the
        # leftover sibling so a crash never strands a partial file.
        try:
            tmp.unlink()
        except OSError:
            pass


def _next_id(prefix: str, existing: list) -> str:
    """Generate the next sequential ID like ``F-001``, ``S-001``.

    Tolerates a present-but-null ``id`` (``{"id": null}``) and non-dict entries in a
    malformed / hand-edited artifact rather than crashing on ``None.startswith``. (#1923)
    """
    max_n = 0
    for entry in existing:
        if not isinstance(entry, dict):
            continue
        eid = entry.get("id") or ""
        if isinstance(eid, str) and eid.startswith(prefix):
            try:
                max_n = max(max_n, int(eid[len(prefix):]))
            except ValueError:
                pass
    return f"{prefix}{max_n + 1:03d}"


def _match_index(existing: list, key_fields: tuple[str, ...], target: tuple) -> int | None:
    """Index of the first *dict* entry whose ``key_fields`` equal ``target``, else None.

    Used for idempotent upserts so an MCP retry or lane re-run updates the existing
    record in place instead of appending a duplicate. Non-dict entries are skipped
    rather than crashing the comparison. (#1084 / #1923)
    """
    for i, entry in enumerate(existing):
        if not isinstance(entry, dict):
            continue
        if tuple(entry.get(f) for f in key_fields) == target:
            return i
    return None


def _upsert_raw(existing: list, fields: dict, idx: int | None) -> list:
    """Key-preserving upsert — the one shared merge for every Phase-4 persist path.

    Overlays ``fields`` onto the *raw* existing dict at ``idx`` so any key not in
    ``fields`` — e.g. a #1292 ``lineage`` trail or other enrichment that is not a
    dataclass field — survives the load → modify → save round-trip; or appends
    ``fields`` when ``idx`` is None. Records are never rebuilt from the dataclass
    (which is what silently dropped unknown keys before). Non-dict rows are left in
    place, index-aligned with :func:`_match_index`. (#1923 / #1924)
    """
    rows = list(existing)
    if idx is not None and 0 <= idx < len(rows) and isinstance(rows[idx], dict):
        rows[idx] = {**rows[idx], **fields}
    else:
        rows.append(dict(fields))
    return rows


def _rows_to_models(rows: list, model: type) -> list:
    """Build typed models from raw rows for a function's return value, keeping only
    each model's own fields. The *persisted* artifact retains the full raw rows
    (including unknown keys); this typed view necessarily cannot."""
    field_names = model.__dataclass_fields__  # type: ignore[attr-defined]
    return [
        model(**{k: e[k] for k in field_names if k in e})
        for e in rows
        if isinstance(e, dict)
    ]


# ── public API ──────────────────────────────────────────────────────────


def _overlay(model_cls: type, supplied: dict, *, fid: str, is_new: bool) -> dict:
    """The fields to write for an upsert: only what the caller actually supplied.

    ``asdict(Model(**supplied))`` always contains *every* field, so overlaying it
    onto an existing row reset each value the caller omitted back to its
    signature default — most damagingly ``status`` back to "open" and
    ``needsPoc``/``needsFuzz``/``needsFormal`` back to False, plus
    ``lane``/``hypothesis``/``riskCluster``/``description``. A re-touch that
    meant to change one field silently wiped the rest.

    On the **append** path the row must still be complete, so the dataclass
    fills the remainder; on the **update** path only the supplied keys overlay.
    Callers signal "not supplied" with ``None``. (#2351)
    """
    clean = {k: v for k, v in supplied.items() if v is not None}
    if is_new:
        return asdict(model_cls(id=fid, **clean)) if "id" in {
            f.name for f in fields(model_cls)
        } else asdict(model_cls(**clean))
    return {"id": fid, **clean}




def add_finding(
    output_dir: Path,
    *,
    lane: str | None = None,
    status: str | None = None,
    severity: str | None = None,
    title: str | None = None,
    file: str | None = None,
    line: int | None = None,
    description: str | None = None,
    riskCluster: str | None = None,
    attackObjective: int | None = None,
    hypothesis: str | None = None,
    needsPoc: bool | None = None,
    needsFuzz: bool | None = None,
    needsFormal: bool | None = None,
    finding_id: str = "",
) -> ManualFindings:
    """Append a finding to ``findings.json`` and return the full collection.

    Every optional field defaults to ``None`` meaning *not supplied*: on a
    re-touch of an existing finding only the supplied fields are overlaid, so a
    partial re-add no longer resets the rest. (#2351)
    """
    path = output_dir / "findings.json"
    raw = _load(path)
    existing = raw.get("findings", [])

    # Idempotency: an explicit finding_id, or the same (file, line, title) site,
    # updates the existing record in place instead of appending a duplicate.
    idx = _match_index(existing, ("id",), (finding_id,)) if finding_id else None
    # Skip the site match when the (file, line, title) key is degenerate — two
    # findings with no location/title both key to ("", 0, "") and the second would
    # otherwise silently overwrite the first. (#1923)
    if idx is None and (file or line or title):
        idx = _match_index(
            existing, ("file", "line", "title"), (file or "", line or 0, title or ""),
        )
    fid = (
        finding_id
        or (existing[idx].get("id") if idx is not None and isinstance(existing[idx], dict) else "")
        or _next_id("F-", existing)
    )
    supplied = {
        "lane": lane,
        # A brand-new finding defaults to "open"; a re-touch that does not
        # mention status leaves the stored value alone. (#2351)
        "status": status if status is not None else ("open" if idx is None else None),
        "severity": severity,
        "title": title,
        "file": file,
        "line": line,
        "description": description,
        "riskCluster": riskCluster,
        "attackObjective": attackObjective,
        "hypothesis": hypothesis,
        "needsPoc": needsPoc,
        "needsFuzz": needsFuzz,
        "needsFormal": needsFormal,
    }

    # Key-preserving upsert: overlay onto the raw dict so unknown keys survive.
    rows = _upsert_raw(
        existing, _overlay(Finding, supplied, fid=fid, is_new=idx is None), idx,
    )
    _save(path, {**raw, "findings": rows, "notes": raw.get("notes", "")})
    return ManualFindings(
        findings=_rows_to_models(rows, Finding), notes=raw.get("notes", ""),
    )


def add_suspicious_site(
    output_dir: Path,
    *,
    file: str | None = None,
    function: str | None = None,
    reason: str | None = None,
    lane: str | None = None,
    severity: str | None = None,
    hypothesis: str | None = None,
    riskCluster: str | None = None,
) -> SuspiciousSites:
    """Append a suspicious site to ``suspicious-sites.json``.

    Optional fields default to ``None`` = *not supplied*, so a re-touch overlays
    only what the caller passed. (#2351)
    """
    path = output_dir / "suspicious-sites.json"
    raw = _load(path)
    existing = raw.get("sites", [])

    supplied = {
        "file": file, "function": function, "reason": reason, "lane": lane,
        "severity": severity, "hypothesis": hypothesis, "riskCluster": riskCluster,
    }

    # Idempotency: the same (file, function, reason) site updates in place. (#1084)
    idx = _match_index(
        existing, ("file", "function", "reason"),
        (file or "", function or "", reason or ""),
    )
    rows = _upsert_raw(
        existing,
        _overlay(SuspiciousSite, supplied, fid="", is_new=idx is None),
        idx,
    )
    _save(path, {**raw, "sites": rows})
    return SuspiciousSites(sites=_rows_to_models(rows, SuspiciousSite))


def promote_to_exploit_candidate(
    output_dir: Path,
    *,
    findingId: str = "",
    lane: str | None = None,
    title: str | None = None,
    severity: str | None = None,
    attackPath: str | None = None,
    readyForPoc: bool | None = None,
) -> ReviewExploitCandidates:
    """Append an exploit candidate to ``exploit-candidates.json``.

    Optional fields default to ``None`` = *not supplied*. (#2351)
    """
    path = output_dir / "exploit-candidates.json"
    raw = _load(path)
    existing = raw.get("candidates", [])

    supplied = {
        "findingId": findingId, "lane": lane, "title": title,
        "severity": severity, "attackPath": attackPath, "readyForPoc": readyForPoc,
    }

    # Idempotency: never promote the same findingId twice — update in place.
    # (An empty findingId can't be deduped, so it always appends.) (#1084)
    idx = _match_index(existing, ("findingId",), (findingId,)) if findingId else None
    overlay = _overlay(
        ReviewExploitCandidate, supplied, fid="", is_new=idx is None,
    )
    overlay.pop("id", None)  # ReviewExploitCandidate keys on findingId
    rows = _upsert_raw(existing, overlay, idx)
    _save(path, {**raw, "candidates": rows})
    return ReviewExploitCandidates(
        candidates=_rows_to_models(rows, ReviewExploitCandidate),
    )


def add_untested_invariant(
    output_dir: Path,
    *,
    description: str | None = None,
    category: str | None = None,
    source: str | None = None,
    invariant_id: str = "",
) -> UntestedInvariants:
    """Append an untested invariant to ``untested-invariants.json``.

    Optional fields default to ``None`` = *not supplied*. (#2351)
    """
    path = output_dir / "untested-invariants.json"
    raw = _load(path)
    existing = raw.get("invariants", [])

    # Idempotency: an explicit invariant_id, or the same (description, category),
    # updates in place instead of appending a duplicate. (#1084)
    idx = _match_index(existing, ("id",), (invariant_id,)) if invariant_id else None
    if idx is None and (description or category):
        idx = _match_index(
            existing, ("description", "category"),
            (description or "", category or ""),
        )
    iid = (
        invariant_id
        or (existing[idx].get("id") if idx is not None and isinstance(existing[idx], dict) else "")
        or _next_id("UI-", existing)
    )
    supplied = {"description": description, "category": category, "source": source}
    rows = _upsert_raw(
        existing,
        _overlay(UntestedInvariant, supplied, fid=iid, is_new=idx is None),
        idx,
    )
    _save(path, {**raw, "invariants": rows})
    return UntestedInvariants(invariants=_rows_to_models(rows, UntestedInvariant))
