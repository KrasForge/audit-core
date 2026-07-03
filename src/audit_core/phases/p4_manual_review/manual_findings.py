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
    """Load a JSON file, returning ``{}`` on miss or decode error."""
    if path.exists():
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            pass
    return {}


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

    fid = finding_id or _next_id("F-", existing)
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

    # Rebuild typed model from existing data + new entry.
    findings_list = [
        Finding(**{k: e[k] for k in Finding.__dataclass_fields__ if k in e})
        for e in existing
    ]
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

    sites_list = [
        SuspiciousSite(**{k: e[k] for k in SuspiciousSite.__dataclass_fields__ if k in e})
        for e in existing
    ]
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

    cands_list = [
        ReviewExploitCandidate(
            **{k: e[k] for k in ReviewExploitCandidate.__dataclass_fields__ if k in e}
        )
        for e in existing
    ]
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

    iid = invariant_id or _next_id("UI-", existing)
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
    inv_list.append(entry)
    result = UntestedInvariants(invariants=inv_list)
    _save(path, result.to_dict())
    return result
