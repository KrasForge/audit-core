"""Diff-aware / incremental re-audit mode: scope a re-run to what changed.

Retainer and continuous engagements re-audit the same protocol repeatedly, and
paying full price every run is wasteful. This module supplies the two pieces the
pipeline was missing to make an "audit only the delta" run mode economical:

* a **reverse-dependency closure** over the Solidity ``import`` graph, so the
  changed surface can be widened to include the *callers* of changed code (a
  change to ``B.sol`` can break every file that imports it, directly or
  transitively); and
* a **findings delta** that compares a baseline run's findings against the
  current run and buckets them into *new / changed / still-open / newly-fixed*,
  carrying unchanged statuses forward from the baseline.

Both operate on plain data (paths and finding dicts), so they are trivially
unit-testable and free of pipeline wiring. ``run_reaudit_delta`` assembles the
``reaudit-delta.json`` artefact from the two.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from pathlib import PurePosixPath

from audit_core.models import canonical_finding_id

# ── reverse-dependency closure ──────────────────────────────────────────────

# ``import "./X.sol";``  /  ``import {A} from "../lib/X.sol";``  /
# ``import * as Y from "X.sol";``  /  the legacy ``import "./X.sol" as Y;`` (alias
# *after* the path) — capture the quoted path only. Anything between the closing
# quote and the terminating ``;`` (e.g. `` as Y``) is tolerated so the legacy
# aliased form is not dropped, which would silently omit a real importer from the
# reverse-dependency closure (and thus from a PR diff re-scan).
_IMPORT_RE = re.compile(
    r'import\s+(?:[^"\';]*?\bfrom\s+)?["\']([^"\']+)["\'][^;]*;',
)


def _normalise(path: str) -> str:
    """Repo-relative POSIX form with ``.`` / ``..`` segments collapsed."""
    parts: list[str] = []
    for seg in PurePosixPath(path).parts:
        if seg == ".":
            continue
        if seg == ".." and parts and parts[-1] != "..":
            parts.pop()
            continue
        parts.append(seg)
    return "/".join(parts)


def _resolve_import(importer: str, target: str) -> str:
    """Resolve an ``import`` target relative to the importing file.

    Relative targets (``./`` or ``../``) resolve against the importer's
    directory; anything else is treated as already repo-relative (bare or
    remapped imports keep their given path). The result is normalised so it can
    be compared against repo-relative source keys.
    """
    if target.startswith("./") or target.startswith("../"):
        base = PurePosixPath(importer).parent
        return _normalise(str(base / target))
    return _normalise(target)


def import_edges(sources: dict[str, str]) -> dict[str, set[str]]:
    """Map each source file to the set of in-repo files it imports.

    *sources* is ``{repo-relative path: text}``. Only edges whose resolved
    target is itself a key of *sources* are kept, so imports of vendored
    libraries outside the audited set are ignored rather than inventing nodes.
    """
    keys = set(sources)
    edges: dict[str, set[str]] = {}
    for path, text in sources.items():
        deps: set[str] = set()
        for m in _IMPORT_RE.finditer(text):
            resolved = _resolve_import(path, m.group(1))
            if resolved in keys and resolved != path:
                deps.add(resolved)
        edges[path] = deps
    return edges


def reverse_dependency_closure(
    changed: list[str], sources: dict[str, str]
) -> list[str]:
    """Expand *changed* with every file that (transitively) imports it.

    A change to a file can break any of its callers, so re-auditing only the
    literal diff misses regressions in the dependents. This walks the reverse of
    the ``import`` graph from the changed set and returns the closure — the
    changed files plus all their direct and transitive importers — sorted and
    de-duplicated. Files in *changed* that are not in *sources* are still carried
    through, so a changed non-source (or an unread file) is never dropped.
    """
    edges = import_edges(sources)
    dependents: dict[str, set[str]] = defaultdict(set)
    for importer, deps in edges.items():
        for dep in deps:
            dependents[dep].add(importer)

    closure: set[str] = set(changed)
    queue: deque[str] = deque(changed)
    while queue:
        node = queue.popleft()
        for importer in dependents.get(node, ()):
            if importer not in closure:
                closure.add(importer)
                queue.append(importer)
    return sorted(closure)


# ── findings delta ──────────────────────────────────────────────────────────

# Statuses that mean a finding is no longer live. Everything else (open,
# confirmed, acknowledged, disputed, no-fix-found, ...) counts as still-open, so
# an unrecognised status errs toward "open" rather than silently closing.
_CLOSED_STATUSES = frozenset({
    "fixed", "mitigated", "resolved", "closed", "verified",
    "false-positive", "wont-fix", "not-applicable", "invalid",
})


def _fid(finding: dict) -> str:
    """Stable identity of a finding — the canonical id precedence (#1284).

    Delegates to :func:`canonical_finding_id` (findingId -> id -> candidateId ->
    sourceId). The old ``id or findingId`` form ignored ``candidateId`` /
    ``sourceId``, so a candidate-only finding (no ``id``/``findingId`` yet — an
    explicitly-tracked category) resolved to ``""`` and was dropped from every
    delta bucket, silently under-counting a re-audit (regression of #1186).
    Using the shared id also makes the delta join on the *same* identity the
    rest of the pipeline uses.
    """
    return canonical_finding_id(finding)


def _status(finding: dict) -> str:
    return str(finding.get("status") or "").strip().lower()


def _severity(finding: dict) -> str:
    return str(finding.get("severity") or "").strip().lower()


def _is_open(finding: dict) -> bool:
    return _status(finding) not in _CLOSED_STATUSES


def _index(findings: list[dict]) -> dict[str, dict]:
    """Index findings by id, keeping the first occurrence of each id."""
    out: dict[str, dict] = {}
    for f in findings:
        fid = _fid(f)
        if fid and fid not in out:
            out[fid] = f
    return out


def diff_findings(baseline: list[dict], current: list[dict]) -> dict:
    """Bucket findings into new / changed / still-open / newly-fixed.

    Matching is by finding id. For an id present in both runs the transition
    decides the bucket:

    * baseline **open** → current **closed** (or absent) — ``newlyFixed``;
    * status or severity changed (and not a fix) — ``changed``, with the
      before/after recorded;
    * unchanged and still open — ``stillOpen``;
    * unchanged and closed — ``carriedForward`` (status carried from baseline,
      nothing to re-review).

    An id only in the current run is ``new``. A baseline id absent from the
    current run is treated as ``newlyFixed`` when it was open (the re-scan of the
    changed surface no longer reports it) and otherwise carried forward.
    """
    base_idx = _index(baseline)
    cur_idx = _index(current)

    new: list[str] = []
    changed: list[dict] = []
    still_open: list[str] = []
    newly_fixed: list[str] = []
    carried: list[str] = []

    for fid, cur in cur_idx.items():
        base = base_idx.get(fid)
        if base is None:
            new.append(fid)
            continue
        base_open, cur_open = _is_open(base), _is_open(cur)
        if base_open and not cur_open:
            newly_fixed.append(fid)
        elif _status(base) != _status(cur) or _severity(base) != _severity(cur):
            changed.append({
                "id": fid,
                "from": {"status": _status(base), "severity": _severity(base)},
                "to": {"status": _status(cur), "severity": _severity(cur)},
            })
        elif cur_open:
            still_open.append(fid)
        else:
            carried.append(fid)

    for fid, base in base_idx.items():
        if fid in cur_idx:
            continue
        # Present at baseline, gone from the current run.
        (newly_fixed if _is_open(base) else carried).append(fid)

    new.sort()
    still_open.sort()
    newly_fixed.sort()
    carried.sort()
    changed.sort(key=lambda c: c["id"])

    counts = {
        "new": len(new),
        "changed": len(changed),
        "stillOpen": len(still_open),
        "newlyFixed": len(newly_fixed),
        "carriedForward": len(carried),
    }
    return {
        "counts": counts,
        "new": new,
        "changed": changed,
        "stillOpen": still_open,
        "newlyFixed": newly_fixed,
        "carriedForward": carried,
    }


# ── orchestrator ─────────────────────────────────────────────────────────────


def run_reaudit_delta(
    baseline_findings: list[dict],
    current_findings: list[dict],
    *,
    baseline_ref: str = "",
    changed_files: list[str] | None = None,
    sources: dict[str, str] | None = None,
) -> dict:
    """Assemble the ``reaudit-delta.json`` artefact.

    Combines the findings delta with the re-audit *scope*: the changed files and,
    when *sources* is supplied, their reverse-dependency closure (the changed
    surface widened to its callers). Both scope fields are always present so the
    artefact records what the incremental run actually covered.
    """
    changed = list(changed_files or [])
    scope: dict = {
        "baselineRef": baseline_ref,
        "changedFiles": sorted(changed),
    }
    if sources is not None and changed:
        closure = reverse_dependency_closure(changed, sources)
        scope["reAuditScope"] = closure
        scope["dependents"] = sorted(set(closure) - set(changed))
    else:
        scope["reAuditScope"] = sorted(changed)
        scope["dependents"] = []

    delta = diff_findings(baseline_findings, current_findings)
    return {"scope": scope, **delta}
