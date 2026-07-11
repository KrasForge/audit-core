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


def _load(path: Path) -> dict:
    """Load a JSON file, returning ``{}`` only when it does not exist.

    A *decode* error is NOT swallowed: findings.json is the auditor's work
    product, and silently returning ``{}`` would make the next ``add_*`` rebuild
    from empty and ``_save`` overwrite every prior confirmed finding. Instead
    back the corrupt file up to ``<name>.corrupt`` and raise, so the loss is
    visible and recoverable rather than silent. (#1082)
    """
    if not path.exists():
        return {}
    text = path.read_text()  # OSError propagates — never silently drop data
    try:
        return json.loads(text)
    except json.JSONDecodeError as exc:
        backup = path.with_name(path.name + ".corrupt")
        try:
            backup.write_text(text)
        except OSError:
            backup = None  # type: ignore[assignment]
        raise ValueError(
            f"{path} is not valid JSON ({exc}); "
            + (f"backed it up to {backup} and " if backup else "")
            + "refusing to overwrite it. Restore or fix the file, then retry."
        ) from exc


def _save(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def _next_id(prefix: str, existing: list[dict]) -> str:
    """Generate the next sequential ID like ``F-001``, ``S-001``."""
    max_n = 0
    for entry in existing:
        eid = entry.get("id", "")
        if eid.startswith(prefix):
            try:
                max_n = max(max_n, int(eid[len(prefix):]))
            except ValueError:
                pass
    return f"{prefix}{max_n + 1:03d}"


def _match_index(existing: list[dict], key_fields: tuple[str, ...], target: tuple) -> int | None:
    """Index of the first entry whose ``key_fields`` equal ``target``, else None.

    Used for idempotent upserts so an MCP retry or lane re-run updates the
    existing record in place instead of appending a duplicate. (#1084)
    """
    for i, entry in enumerate(existing):
        if tuple(entry.get(f) for f in key_fields) == target:
            return i
    return None


# ── public API ──────────────────────────────────────────────────────────


def add_finding(
    output_dir: Path,
    *,
    lane: str = "",
    status: str = "open",
    severity: str = "",
    title: str = "",
    file: str = "",
    line: int = 0,
    description: str = "",
    riskCluster: str = "",
    attackObjective: int = 0,
    hypothesis: str = "",
    needsPoc: bool = False,
    needsFuzz: bool = False,
    needsFormal: bool = False,
    finding_id: str = "",
) -> ManualFindings:
    """Append a finding to ``findings.json`` and return the full collection."""
    path = output_dir / "findings.json"
    raw = _load(path)
    existing = raw.get("findings", [])

    # Idempotency: an explicit finding_id, or the same (file, line, title) site,
    # updates the existing record in place instead of appending a duplicate.
    idx = _match_index(existing, ("id",), (finding_id,)) if finding_id else None
    if idx is None:
        idx = _match_index(existing, ("file", "line", "title"), (file, line, title))
    fid = (
        finding_id
        or (existing[idx].get("id") if idx is not None else "")
        or _next_id("F-", existing)
    )
    entry = Finding(
        id=fid,
        lane=lane,
        status=status,
        severity=severity,
        title=title,
        file=file,
        line=line,
        description=description,
        riskCluster=riskCluster,
        attackObjective=attackObjective,
        hypothesis=hypothesis,
        needsPoc=needsPoc,
        needsFuzz=needsFuzz,
        needsFormal=needsFormal,
    )

    # Rebuild typed model from existing data, then upsert the new entry.
    findings_list = [
        Finding(**{k: e[k] for k in Finding.__dataclass_fields__ if k in e})
        for e in existing
    ]
    if idx is not None:
        findings_list[idx] = entry
    else:
        findings_list.append(entry)
    result = ManualFindings(findings=findings_list, notes=raw.get("notes", ""))
    _save(path, result.to_dict())
    return result


def add_suspicious_site(
    output_dir: Path,
    *,
    file: str = "",
    function: str = "",
    reason: str = "",
    lane: str = "",
    severity: str = "",
    hypothesis: str = "",
    riskCluster: str = "",
) -> SuspiciousSites:
    """Append a suspicious site to ``suspicious-sites.json``."""
    path = output_dir / "suspicious-sites.json"
    raw = _load(path)
    existing = raw.get("sites", [])

    entry = SuspiciousSite(
        file=file,
        function=function,
        reason=reason,
        lane=lane,
        severity=severity,
        hypothesis=hypothesis,
        riskCluster=riskCluster,
    )

    # Idempotency: the same (file, function, reason) site updates in place. (#1084)
    idx = _match_index(existing, ("file", "function", "reason"), (file, function, reason))
    sites_list = [
        SuspiciousSite(**{k: e[k] for k in SuspiciousSite.__dataclass_fields__ if k in e})
        for e in existing
    ]
    if idx is not None:
        sites_list[idx] = entry
    else:
        sites_list.append(entry)
    result = SuspiciousSites(sites=sites_list)
    _save(path, result.to_dict())
    return result


def promote_to_exploit_candidate(
    output_dir: Path,
    *,
    findingId: str = "",
    lane: str = "",
    title: str = "",
    severity: str = "",
    attackPath: str = "",
    readyForPoc: bool = False,
) -> ReviewExploitCandidates:
    """Append an exploit candidate to ``exploit-candidates.json``."""
    path = output_dir / "exploit-candidates.json"
    raw = _load(path)
    existing = raw.get("candidates", [])

    entry = ReviewExploitCandidate(
        findingId=findingId,
        lane=lane,
        title=title,
        severity=severity,
        attackPath=attackPath,
        readyForPoc=readyForPoc,
    )

    # Idempotency: never promote the same findingId twice — update in place.
    # (An empty findingId can't be deduped, so it always appends.) (#1084)
    idx = _match_index(existing, ("findingId",), (findingId,)) if findingId else None
    cands_list = [
        ReviewExploitCandidate(
            **{k: e[k] for k in ReviewExploitCandidate.__dataclass_fields__ if k in e}
        )
        for e in existing
    ]
    if idx is not None:
        cands_list[idx] = entry
    else:
        cands_list.append(entry)
    result = ReviewExploitCandidates(candidates=cands_list)
    _save(path, result.to_dict())
    return result


def add_untested_invariant(
    output_dir: Path,
    *,
    description: str = "",
    category: str = "",
    source: str = "",
    invariant_id: str = "",
) -> UntestedInvariants:
    """Append an untested invariant to ``untested-invariants.json``."""
    path = output_dir / "untested-invariants.json"
    raw = _load(path)
    existing = raw.get("invariants", [])

    # Idempotency: an explicit invariant_id, or the same (description, category),
    # updates in place instead of appending a duplicate. (#1084)
    idx = _match_index(existing, ("id",), (invariant_id,)) if invariant_id else None
    if idx is None:
        idx = _match_index(existing, ("description", "category"), (description, category))
    iid = (
        invariant_id
        or (existing[idx].get("id") if idx is not None else "")
        or _next_id("UI-", existing)
    )
    entry = UntestedInvariant(
        id=iid,
        description=description,
        category=category,
        source=source,
    )

    inv_list = [
        UntestedInvariant(
            **{k: e[k] for k in UntestedInvariant.__dataclass_fields__ if k in e}
        )
        for e in existing
    ]
    if idx is not None:
        inv_list[idx] = entry
    else:
        inv_list.append(entry)
    result = UntestedInvariants(invariants=inv_list)
    _save(path, result.to_dict())
    return result
