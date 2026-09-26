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
from collections.abc import Mapping
from pathlib import Path, PurePosixPath
from typing import Any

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


def diff_findings(
    baseline: list[dict],
    current: list[dict],
    *,
    pairing: Mapping[str, Mapping[str, Any]] | None = None,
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

    *pairing* is the typed model's answers (10.12), keyed by a baseline id with
    no id match: ``{"pairs": {current id: same-issue Noul}, "missing": Choice}``.
    Id equality used to be the only join, so a renumbered finding read as new
    plus newly fixed, and a finding whose file was not re-scanned counted as
    fixed. With *pairing*, a pair that clears the bench threshold is joined
    whatever its id, and an open baseline finding that is still unmatched is
    ``newlyFixed`` only when the missing-id Choice says ``fixed``; the other
    classes get their own buckets. ``None`` (the no-key path) is the id join
    exactly, and adds no key to the result. (#3895)
    """
    base_idx = _index(baseline)
    cur_idx = _index(current)
    paired, pair_rows = _identity_pairs(base_idx, cur_idx, pairing)

    new: list[str] = []
    changed: list[dict] = []
    still_open: list[str] = []
    newly_fixed: list[str] = []
    carried: list[str] = []

    for fid, cur in cur_idx.items():
        base = base_idx.get(fid)
        if base is None and fid in paired:
            base = base_idx[paired[fid]]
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

    out_of_scope: list[str] = []
    merged: list[str] = []
    missing_rows: list[dict] = []
    paired_base = set(paired.values())
    for fid, base in base_idx.items():
        if fid in cur_idx or fid in paired_base:
            continue
        # Present at baseline, gone from the current run.
        if not _is_open(base):
            carried.append(fid)
            continue
        ans = ((pairing or {}).get(fid) or {}).get("missing")
        if ans is None:
            newly_fixed.append(fid)
            continue
        from audit_core.phases.p10_monitoring import jev_signals as _js

        label = _js.confident_label(ans, _js.MISSING_TAU)
        bucket = {"out-of-rescanned-scope": out_of_scope,
                  "merged/renamed": merged}.get(label or "", newly_fixed)
        bucket.append(fid)
        missing_rows.append({"id": fid, **_js.stamp(
            ans, "newlyFixed", applied=label is not None, value=label or "unknown")})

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
    out: dict = {
        "counts": counts,
        "new": new,
        "changed": changed,
        "stillOpen": still_open,
        "newlyFixed": newly_fixed,
        "carriedForward": carried,
    }
    if pairing:
        out_of_scope.sort()
        merged.sort()
        counts["pairedByIdentity"] = len(pair_rows)
        counts["outOfRescannedScope"] = len(out_of_scope)
        counts["mergedOrRenamed"] = len(merged)
        out["pairedByIdentity"] = pair_rows
        out["outOfRescannedScope"] = out_of_scope
        out["mergedOrRenamed"] = merged
        out["missingIdDecisions"] = sorted(missing_rows, key=lambda r: r["id"])
    return out


def _identity_pairs(
    base_idx: dict[str, dict],
    cur_idx: dict[str, dict],
    pairing: Mapping[str, Mapping[str, Any]] | None,
) -> tuple[dict[str, str], list[dict]]:
    """``({current id: baseline id}, records)`` for the same-issue pairs. Pure.

    Only ids with no id match on either side are paired, highest probability
    first, one-to-one, and only at P >= the bench threshold. (#3895)
    """
    if not pairing:
        return {}, []
    from audit_core.phases.p10_monitoring import jev_signals as _js

    cands = []
    for bid, rec in pairing.items():
        if bid not in base_idx or bid in cur_idx:
            continue
        for cid, ans in ((rec or {}).get("pairs") or {}).items():
            if cid in cur_idx and cid not in base_idx and ans is not None \
                    and float(ans.value) >= _js.SAME_ISSUE_TAU:
                cands.append((-float(ans.value), bid, cid, ans))
    cands.sort(key=lambda t: (t[0], t[1], t[2]))
    paired: dict[str, str] = {}
    rows: list[dict] = []
    used: set[str] = set()
    for _p, bid, cid, ans in cands:
        if bid in used or cid in paired:
            continue
        used.add(bid)
        paired[cid] = bid
        rows.append({"baseline": bid, "current": cid,
                     "heuristicValue": "unpaired: the ids differ", **ans.provenance()})
    rows.sort(key=lambda r: (r["baseline"], r["current"]))
    return paired, rows


def unmatched_ids(baseline: list[dict], current: list[dict]) -> tuple[list[dict], list[dict]]:
    """``(baseline-only, current-only)`` findings by id: what 10.12 pairs. Pure."""
    base_idx, cur_idx = _index(baseline), _index(current)
    return ([f for k, f in base_idx.items() if k not in cur_idx],
            [f for k, f in cur_idx.items() if k not in base_idx])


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


def apply_change_answers(
    decisions: list[dict], answers: Mapping[int, Mapping[str, Any]] | None,
) -> None:
    """Layer the 10.7 typed answers over the deterministic rows, in place. Pure.

    ``classify_change`` decides from the change KIND and whether it touches
    scope, so every in-scope source change is a diff-aware audit and every
    on-chain change a re-scope, whatever it did: a comment-only diff costs the
    same as a rewrite of ``withdraw``. The action and re-entry Choices read the
    hunk and the function it touches. A confident answer replaces the row's
    ``action`` / ``reAuditPhase``; a low-confidence one records ``unknown`` and
    the conservative ``re-scope`` (or the deterministic action when that is
    already the more expensive ``full-reaudit``). The deterministic values stay
    as ``heuristicValue``, and a row the model did not answer is untouched. (#3890)
    """
    if not answers:
        return
    from audit_core.phases.p10_monitoring import jev_signals as _js

    for i, row in enumerate(decisions):
        a = answers.get(i) or {}
        act, ph = a.get("action"), a.get("reAuditPhase")
        if act is None:
            continue
        h_action, h_phase = row.get("action", ""), row.get("reAuditPhase", "")
        label = _js.confident_label(act, _js.CHANGE_TAU)
        phase = _js.confident_label(ph, _js.CHANGE_TAU) if ph is not None else None
        if label is None:
            action = h_action if h_action == "full-reaudit" else "re-scope"
            new_phase = h_phase if h_action == "full-reaudit" else (
                phase or h_phase or CHANGE_CLASS_TABLE["upgrade"][1])
        elif label == "no-op":
            action, new_phase = "no-op", ""
        else:
            action = label
            new_phase = phase or h_phase or "0"
        row["action"], row["reAuditPhase"] = action, new_phase
        jev_rec = {"action": _js.stamp(act, h_action, applied=label is not None,
                                       value=label or "unknown")}
        if ph is not None:
            jev_rec["reAuditPhase"] = _js.stamp(ph, h_phase, applied=phase is not None
                                                and label not in (None, "no-op"),
                                                value=phase or "unknown")
        row["jev"] = jev_rec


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
    repo: Path | None = None,
    audit_output: Path | None = None,
    diff_range: tuple[str, str | None] | None = None,
    invariants: dict | None = None,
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

    *repo*, *audit_output* (the audit-output root the Jev session records
    under), *diff_range* (``(since, until)``, for the hunks) and *invariants*
    feed the typed model: 10.7 layers an action / re-entry Choice on each
    change row, 10.12 pairs renumbered findings and classifies a missing id.
    Without ``TYPESAFE_API_KEY`` none of it runs and the artefact is
    byte-identical. (#3890, #3895)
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
        *(changes or []),
        *({"kind": "code-change", "files": [f]} for f in sorted(changed)),
    ]
    all_changes = [c for c in all_changes if isinstance(c, dict)]
    decisions = classify_changes(all_changes, list(in_scope or []))

    from audit_core.phases.p10_monitoring import jev_signals as _js

    pairing = None
    with _js.session(audit_output) as js:
        if js.enabled:
            hunks: dict[str, str] = {}
            if repo is not None and diff_range and diff_range[0]:
                for f in sorted(changed):
                    hunks[f] = _js.file_diff(repo, diff_range[0], diff_range[1], f)
            asked = _js.ask_changes(js, decisions, all_changes, repo=repo, hunks=hunks,
                                    baseline=baseline_findings, invariants=invariants)
            apply_change_answers(decisions, asked.answers)
            base_only, cur_only = unmatched_ids(baseline_findings, current_findings)
            if base_only:
                pa = _js.ask_pairings(js, base_only, cur_only, repo=repo,
                                      rescanned=scope["reAuditScope"] or None, fid=_fid)
                pairing = {
                    bid: {"pairs": {k.split(":", 1)[1]: v for k, v in a.items()
                                    if k.startswith("same:")},
                          "missing": a.get("missing")}
                    for bid, a in pa.answers.items()
                }
    delta = diff_findings(baseline_findings, current_findings, pairing=pairing)
    return {"scope": scope, **delta, "changeDecisions": decisions}
