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
  carrying unchanged statuses forward from the baseline; and
* a **per-change decision** (``classify_change``): each change is ``no-op``,
  ``diff-aware-audit``, ``full-reaudit`` or ``re-scope``, with the phase the
  re-audit re-enters and the reason. (#3909)

Both operate on plain data (paths and finding dicts), so they are trivially
unit-testable and free of pipeline wiring. ``run_reaudit_delta`` assembles the
``reaudit-delta.json`` artefact from the two.
"""

from __future__ import annotations

import re
from collections import defaultdict, deque
from dataclasses import asdict
from pathlib import PurePosixPath

from audit_core.models import ChangeDecision, _strip_empty_jev, canonical_finding_id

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


# ── per-change re-audit decision ────────────────────────────────────────────

#: Change class → (action, phase the re-audit re-enters). The four on-chain
#: classes keep the doc 10.3.2 mapping ``automated_monitoring`` has always
#: written (#1248): an upgrade-model change and a dependency bump re-enter
#: Phase 1, a new deployment Phase 0, a parameter change Phase 2. A source
#: change to in-scope code is the case the diff-aware mode exists for, so it is
#: a ``diff-aware-audit`` re-entering triage over the reverse-dependency closure.
CHANGE_CLASS_ACTIONS: dict[str, tuple[str, str]] = {
    "upgrade": ("re-scope", "1"),
    "new-deployment": ("re-scope", "0"),
    "param-change": ("re-scope", "2"),
    "dependency-bump": ("re-scope", "1"),
    "code-change": ("diff-aware-audit", "3"),
}


def _stem(path: str) -> str:
    return PurePosixPath(str(path).replace("\\", "/")).stem.lower()


def _in_scope(locus: str, in_scope: list[str]) -> bool:
    """Whether *locus* (a path or contract name) is named by *in_scope*."""
    text = str(locus or "").replace("\\", "/")
    if not text:
        return False
    for entry in in_scope:
        e = str(entry or "").replace("\\", "/").strip()
        if not e:
            continue
        if e in text or _stem(e) == _stem(text):
            return True
    return False


def scope_in_scope(scope: object) -> list[str] | None:
    """The ``inScope`` entries of a ``scope.json`` payload, or ``None``.

    ``None`` (no scope.json, or one with no ``inScope``) means the scope is
    unknown, which ``classify_change`` must not read as "nothing in scope".
    """
    if not isinstance(scope, dict):
        return None
    entries = [str(e) for e in (scope.get("inScope") or []) if str(e or "").strip()]
    return entries or None


def classify_change(
    change: dict,
    *,
    in_scope: list[str] | None = None,
    sources: dict[str, str] | None = None,
) -> ChangeDecision:
    """Decide what one change costs to re-audit. Deterministic and pure.

    Rules, in order:

    1. a change whose locus (``file`` / ``contract`` / ``target``) is named by
       no *in_scope* entry is ``no-op``. Only with a known scope: absent one,
       nothing is provably out of scope, so the rule does not fire (an unknown
       scope is not an empty one);
    2. an unrecognised change class is ``re-scope`` from Phase 0, the
       conservative answer when the class itself is unknown;
    3. a ``code-change`` whose reverse-dependency closure reaches every
       in-scope source file is a ``full-reaudit``: a diff-aware run over it
       would cover the whole tree anyway;
    4. otherwise the ``CHANGE_CLASS_ACTIONS`` row for its class.
    """
    kind = str(change.get("kind") or change.get("trigger") or "").strip()
    locus = str(
        change.get("file") or change.get("contract") or change.get("target") or ""
    )
    label = str(change.get("change") or locus or kind)

    if in_scope and locus and not _in_scope(locus, in_scope):
        return ChangeDecision(
            change=label, kind=kind, action="no-op", reAuditPhase="",
            reason=f"{locus} is named by no in-scope entry",
        )
    if kind not in CHANGE_CLASS_ACTIONS:
        return ChangeDecision(
            change=label, kind=kind, action="re-scope", reAuditPhase="0",
            reason=f"unrecognised change class {kind!r}: re-scope from Phase 0",
        )
    action, phase = CHANGE_CLASS_ACTIONS[kind]
    if kind == "code-change" and sources and in_scope and locus:
        scoped = {p for p in sources if _in_scope(p, in_scope)}
        closure = set(reverse_dependency_closure([locus], sources))
        if len(scoped) > 1 and scoped <= closure:
            return ChangeDecision(
                change=label, kind=kind, action="full-reaudit",
                reAuditPhase=phase,
                reason=(
                    f"{locus} is imported, directly or transitively, by all "
                    f"{len(scoped)} in-scope source files"
                ),
            )
    return ChangeDecision(
        change=label, kind=kind, action=action, reAuditPhase=phase,
        reason=f"{kind} touching in-scope code",
    )


# ── orchestrator ─────────────────────────────────────────────────────────────


def run_reaudit_delta(
    baseline_findings: list[dict],
    current_findings: list[dict],
    *,
    baseline_ref: str = "",
    changed_files: list[str] | None = None,
    sources: dict[str, str] | None = None,
    changes: list[dict] | None = None,
    in_scope: list[str] | None = None,
) -> dict:
    """Assemble the ``reaudit-delta.json`` artefact.

    Combines the findings delta with the re-audit *scope*: the changed files and,
    when *sources* is supplied, their reverse-dependency closure (the changed
    surface widened to its callers). Both scope fields are always present so the
    artefact records what the incremental run actually covered.

    ``changeDecisions`` holds one :class:`ChangeDecision` per change: each
    changed file as a ``code-change``, plus any on-chain *changes* the caller
    supplies (``{"change", "kind", "contract"|"file"}``). *in_scope* is the
    engagement's ``scope.inScope`` list; without it no change is called
    ``no-op``. (#3909)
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

    all_changes = [
        *[c for c in (changes or []) if isinstance(c, dict)],
        *({"change": f, "kind": "code-change", "file": f} for f in sorted(changed)),
    ]
    decisions = [
        _strip_empty_jev(asdict(classify_change(c, in_scope=in_scope, sources=sources)))
        for c in all_changes
    ]

    delta = diff_findings(baseline_findings, current_findings)
    return {"scope": scope, "changeDecisions": decisions, **delta}
