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

import json
import re
from collections import defaultdict, deque
from pathlib import Path, PurePosixPath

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


# ── per-change re-scope classification ──────────────────────────────────────

# The p10 docs described a per-change no-op / diff-audit / re-scope classifier,
# and none existed: `_default_diff_triggers` was a static table whose every row
# was `re-scope`, so the answer was always the most expensive one and there was
# no field for a later classifier to fill or for `validate` to hold a run to.
# This is the deterministic default. It is also the ONE change-class table:
# `automated_monitoring._default_diff_triggers` is built from it. (#3909)

#: The actions a change can map to, cheapest first.
CHANGE_ACTIONS: tuple[str, ...] = (
    "no-op", "diff-aware-audit", "re-scope", "full-reaudit",
)

#: change kind → (action, phase to re-enter) for a change that touches scope.
#: The four on-chain trigger kinds follow doc 10.3.2's table: an upgrade-model
#: change and a dependency bump re-enter Phase 1, a new deployment re-scopes from
#: Phase 0, a parameter change re-enters the threat model. A source change to
#: in-scope code is the one the diff-aware mode exists for: re-run triage on the
#: changed surface and its reverse-dependency closure.
CHANGE_CLASS_TABLE: dict[str, tuple[str, str]] = {
    "upgrade": ("re-scope", "1"),
    "new-deployment": ("re-scope", "0"),
    "param-change": ("re-scope", "2"),
    "dependency-bump": ("re-scope", "1"),
    "code-change": ("diff-aware-audit", "3"),
}

_CHANGE_REF_KEYS = ("files", "file", "target", "contract", "contracts", "address")


def _change_refs(change: dict) -> list[str]:
    refs: list[str] = []
    for key in _CHANGE_REF_KEYS:
        v = change.get(key)
        if isinstance(v, str) and v.strip():
            refs.append(v.strip())
        elif isinstance(v, list):
            refs += [str(x).strip() for x in v if str(x or "").strip()]
    return refs


def _stem(ref: str) -> str:
    base = ref.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]
    return base.split(".", 1)[0].lower()


def _ref_in_scope(ref: str, in_scope: list[str]) -> bool:
    """Whether *ref* (a path, contract name or address) names in-scope code.

    Path containment in either direction (a scope entry may be a directory), or
    an equal case-folded stem, so ``Vault``, ``src/Vault.sol`` and a scope entry
    ``contracts/Vault.sol`` agree.
    """
    r = _normalise(ref.replace("\\", "/")).lower()
    for s in in_scope:
        sn = _normalise(str(s).replace("\\", "/")).lower().rstrip("/")
        if not sn:
            continue
        if r == sn or r.startswith(sn + "/") or sn.endswith("/" + r):
            return True
        if _stem(r) and _stem(r) == _stem(sn):
            return True
    return False


def classify_change(change: dict, in_scope: list[str]) -> dict:
    """One change → ``{change, kind, action, reAuditPhase, reason}``. Pure.

    A change that touches no in-scope code is ``no-op``. Otherwise the kind
    decides via :data:`CHANGE_CLASS_TABLE`, and an unrecognised kind is a
    ``full-reaudit`` from Phase 0: a change nobody classified is not cheap.
    When the scope is unknown, or the change names nothing to place, it is
    treated as touching scope — absence of a scope is not evidence a change is
    out of it (empty != clean).
    """
    kind = str(change.get("kind") or change.get("trigger") or "").strip().lower()
    refs = _change_refs(change)
    label = str(change.get("change") or change.get("id") or "") or (
        f"{kind or 'change'}: {', '.join(refs)}" if refs else (kind or "change"))

    if not in_scope:
        why = "the audited scope is unknown, so the change is treated as in scope"
    elif not refs:
        why = "the change names no file, contract or address to place against scope"
    elif not any(_ref_in_scope(r, in_scope) for r in refs):
        return {
            "change": label, "kind": kind, "action": "no-op", "reAuditPhase": "",
            "reason": "touches no in-scope contract: " + ", ".join(refs),
        }
    else:
        why = "touches in-scope code: " + ", ".join(
            r for r in refs if _ref_in_scope(r, in_scope))

    action, phase = CHANGE_CLASS_TABLE.get(kind, ("full-reaudit", "0"))
    if kind not in CHANGE_CLASS_TABLE:
        why += f"; unrecognised change kind {kind or '(blank)'!r}"
    return {
        "change": label, "kind": kind, "action": action, "reAuditPhase": phase,
        "reason": why,
    }


def classify_changes(changes: list[dict], in_scope: list[str]) -> list[dict]:
    """Classify every change record; non-dict rows are skipped. Pure."""
    return [classify_change(c, in_scope) for c in changes if isinstance(c, dict)]


def _read_json(path: Path) -> object:
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def load_change_inputs(
    output_dir: Path, changes_path: str | Path | None,
) -> tuple[list[dict], list[str]]:
    """Shell: read the change records and the audited ``inScope`` list.

    *changes_path* is a JSON file holding a list of change records (or
    ``{"changes": [...]}``); the scope comes from ``p0_scoping/scope.json``
    under *output_dir*. Anything missing or malformed degrades to empty, which
    :func:`classify_change` treats as "scope unknown", never as out of scope.
    """
    changes: list[dict] = []
    if changes_path:
        raw = _read_json(Path(changes_path).expanduser().resolve())
        if isinstance(raw, dict):
            raw = raw.get("changes")
        if isinstance(raw, list):
            changes = [c for c in raw if isinstance(c, dict)]

    in_scope: list[str] = []
    scope = _read_json(Path(output_dir) / "p0_scoping" / "scope.json")
    if isinstance(scope, dict):
        inner = scope.get("scope") if isinstance(scope.get("scope"), dict) else scope
        vals = inner.get("inScope")
        if isinstance(vals, list):
            in_scope = [str(v) for v in vals if str(v or "").strip()]
    return changes, in_scope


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

    ``changeDecisions`` holds one :func:`classify_change` record per change:
    the explicit *changes* (on-chain upgrades, deployments, parameter changes,
    dependency bumps), plus one ``code-change`` per changed file, classified
    against *in_scope* (the engagement's ``scope.json`` ``inScope``). (#3909)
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
    all_changes = [
        *(changes or []),
        *({"kind": "code-change", "files": [f]} for f in sorted(changed)),
    ]
    decisions = classify_changes(all_changes, list(in_scope or []))
    return {"scope": scope, **delta, "changeDecisions": decisions}
