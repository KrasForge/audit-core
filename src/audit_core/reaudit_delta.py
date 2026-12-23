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

import json
import re
from collections import defaultdict, deque
from dataclasses import asdict
from pathlib import Path, PurePosixPath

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


def diff_findings(
    baseline: list[dict],
    current: list[dict],
    *,
    pairs: dict[str, str] | None = None,
    missing: dict[str, str] | None = None,
) -> dict:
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

    Id-only matching read a renumbered finding as one ``new`` plus one
    ``newlyFixed``, and counted a finding whose file was never re-scanned as
    fixed. The typed model (10.12) supplies the two corrections, and nothing
    else does: *pairs* maps a current id to the baseline id it is the same
    issue as, and the pair is bucketed as if the ids matched; *missing* maps
    an unmatched open baseline id to ``out-of-rescanned-scope`` or
    ``merged-renamed``, which then lands in its own bucket instead of
    ``newlyFixed``. Without either, the output is exactly the id-only one.
    (#3895)
    """
    base_idx = _index(baseline)
    cur_idx = _index(current)
    pairs = {c: b for c, b in (pairs or {}).items() if c in cur_idx and b in base_idx}
    missing = missing or {}
    paired_base = set(pairs.values())
    out_of_scope: list[str] = []
    merged: list[str] = []

    new: list[str] = []
    changed: list[dict] = []
    still_open: list[str] = []
    newly_fixed: list[str] = []
    carried: list[str] = []

    for fid, cur in cur_idx.items():
        base = base_idx.get(pairs[fid]) if fid in pairs else base_idx.get(fid)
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
        if fid in cur_idx or fid in paired_base:
            continue
        # Present at baseline, gone from the current run.
        why = missing.get(fid, "fixed")
        if not _is_open(base):
            carried.append(fid)
        elif why == "out-of-rescanned-scope":
            out_of_scope.append(fid)
        elif why == "merged-renamed":
            merged.append(fid)
        else:
            newly_fixed.append(fid)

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
    out = {
        "counts": counts,
        "new": new,
        "changed": changed,
        "stillOpen": still_open,
        "newlyFixed": newly_fixed,
        "carriedForward": carried,
    }
    if pairs or missing:
        out_of_scope.sort()
        merged.sort()
        counts["outOfRescannedScope"] = len(out_of_scope)
        counts["mergedOrRenamed"] = len(merged)
        out["outOfRescannedScope"] = out_of_scope
        out["mergedOrRenamed"] = merged
        out["paired"] = [{"currentId": c, "baselineId": b} for c, b in sorted(pairs.items())]
    return out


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


# ── what the change does ────────────────────────────────────────────────────


def flow_delta(before: list[tuple[str, str]], after: list[tuple[str, str]]) -> dict:
    """The attacker-chosen values that reach state in one version of the source only.

    Both versions are read in full. A function can write state that another file
    declares, so a per-file cache of the unchanged files could give a wrong answer.
    """
    from audit_core.phases.p3_automated_triage.taint_datalog import flows_in_source

    old, new = flows_in_source(before), flows_in_source(after)
    return {
        "newFlows": [{"variable": v, "path": new[v]} for v in sorted(new.keys() - old.keys())],
        "removedFlows": sorted(old.keys() - new.keys()),
        "unchangedFlows": len(old.keys() & new.keys()),
    }


def _held_and_broken(results: dict) -> tuple[set[str], set[str]]:
    def names(rows: object) -> set[str]:
        return {str(r["property"]) for r in (rows if isinstance(rows, list) else [])
                if isinstance(r, dict) and r.get("property")}

    runs = [r for r in results.get("testRuns") or [] if isinstance(r, dict)]
    broken = names(results.get("violations")) | names(
        [r for r in runs if r.get("result") == "fail"])
    held = names(results.get("provenProperties")) | names(
        [r for r in runs if r.get("result") == "pass"])
    return held - broken, broken


def invariant_delta(before: dict, after: dict) -> dict:
    """The properties that held at the baseline, and what became of them.

    Takes two ``test-results.json``. A property that was not tested again is listed,
    because its absence says nothing about the new version.
    """
    held, _ = _held_and_broken(before)
    still, broken = _held_and_broken(after)
    return {
        "broken": sorted(held & broken),
        "notRechecked": sorted(held - broken - still),
        "stillHold": len(held & still),
    }


def behaviour_delta(
    repo: Path, since: str | None, baseline: Path, output_dir: Path,
    sources: dict[str, str] | None,
) -> dict:
    """``flows`` and ``invariants`` for ``reaudit-delta.json``: what the change does.

    One helper for the CLI and the MCP tool. A half that has no input gives its reason.
    """
    from audit_core.gitdiff import UnresolvableRef, sources_at

    def results(root: Path) -> dict | None:
        try:
            data = json.loads(
                (root / "p5_dynamic_analysis" / "test-results.json").read_text(errors="replace"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    flows: dict = {"skippedReason": "no --since commit to compare with"}
    if since and sources is not None:
        try:
            flows = flow_delta(sources_at(repo, since), list(sources.items()))
        except UnresolvableRef as exc:
            flows = {"skippedReason": str(exc)}
    before, after = results(baseline), results(output_dir)
    if before is None or after is None:
        invariants: dict = {"skippedReason": (
            "needs p5_dynamic_analysis/test-results.json in the "
            + ("baseline audit directory" if before is None else "current audit directory"))}
    else:
        invariants = invariant_delta(before, after)
    return {"flows": flows, "invariants": invariants}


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
    repo: Path | str | None = None,
    hunks: dict[str, str] | None = None,
    invariants: dict | None = None,
    output_dir: Path | str | None = None,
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

    *repo*, *hunks* (changed file to its ``git diff`` text), *invariants* and
    *output_dir* feed the typed-decision consumers, which run only with
    ``TYPESAFE_API_KEY`` set: 10.7 classifies each change from its diff and the
    code it touches (#3890), 10.12 pairs renumbered findings and says why a
    baseline finding vanished (#3895). Without the key they are unused.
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
    decided = [classify_change(c, in_scope=in_scope, sources=sources) for c in all_changes]

    from audit_core import jev

    pairs: dict[str, str] | None = None
    missing: dict[str, str] | None = None
    records: dict = {}
    if jev.enabled():
        from audit_core.phases.p10_monitoring import jev_p10

        sess = jev_p10.session(output_dir)
        # The rule's decision is the fallback the model's answer sits beside;
        # a change the scope rule called no-op is a scope fact, not asked.
        jev_p10.classify_changes(
            repo, all_changes, decided, hunks=hunks, baseline=baseline_findings,
            invariants=invariants, sess=sess)
        base_idx, cur_idx = _index(baseline_findings), _index(current_findings)
        gone = [(b, f) for b, f in base_idx.items() if b not in cur_idx and _is_open(f)]
        new = [(c, f) for c, f in cur_idx.items() if c not in base_idx]
        if gone:
            pairs, missing, records = jev_p10.pair_findings(
                repo, gone, new, scope["reAuditScope"], list(cur_idx), sess)

    decisions = [_strip_empty_jev(asdict(d)) for d in decided]
    delta = diff_findings(baseline_findings, current_findings, pairs=pairs, missing=missing)
    out = {"scope": scope, "changeDecisions": decisions, **delta}
    if records:
        out["jev"] = records
    return out


def reaudit_jev_inputs(
    repo: object, output_dir: object, since: str | None, until: str | None,
    changed: list[str],
) -> dict:
    """The typed-decision kwargs of :func:`run_reaudit_delta` (10.7, 10.12).

    One helper for the CLI and the MCP tool, so the two read the same inputs.
    Empty without ``TYPESAFE_API_KEY``: no diff is read and the call is the
    one it was before the model existed. (#3890, #3895)
    """
    from audit_core import jev

    if not jev.enabled():
        return {}
    from audit_core.gitdiff import file_hunks

    out = Path(str(output_dir))
    try:
        invariants = json.loads(
            (out / "p2_threat_modeling" / "invariants.json").read_text(errors="replace"))
    except (OSError, ValueError):
        invariants = None
    return {
        "repo": repo,
        "hunks": file_hunks(Path(str(repo)), since, until, changed) if since and changed else {},
        "invariants": invariants if isinstance(invariants, dict) else None,
        "output_dir": out / "p10_monitoring",
    }
