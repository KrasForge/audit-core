"""Shared merge semantics for ``static-analysis.json``'s ``runs`` array. (#3290)

Every Phase-3 producer folds its rows into one shared artefact, so the merge rule
is a cross-cutting concern rather than each producer's private business. Two
failure modes motivated pulling it out:

**Wholesale overwrite.** ``standard_static_analyzers`` built a fresh
:class:`StaticAnalysis` from only its own runs and the CLI wrote it with
``_emit(path, result.to_dict())``. Run after ``scan_all`` — the order the p3 skill
documents is analyzers *first*, but nothing enforced it — that discarded all 65
source-level detector rows silently, and the artefact then read as though only the
wrapped analyzers had ever run. Coverage loss with no error and no ``skippedReason``
is the worst shape a triage artefact can take.

**Append-only duplication.** Both fold helpers did ``runs.append(...)``
unconditionally, so re-running a producer stacked a second row for the same tool
instead of refreshing it. A re-run to recover from the overwrite above grew the
array 74 → 85 → 90 with duplicate ``stuck-value-scan`` / ``code-hygiene-scan``
rows, double-counting their findings in every downstream tally.

:func:`merge_runs` fixes both: rows are keyed by ``tool`` and replaced in place
(preserving original ordering, so a re-run does not reshuffle the artefact), and
any row the incoming producer does not own is left untouched.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

__all__ = [
    "merge_runs", "merge_into", "annotate_source_coverage",
    "annotate_changed_runs", "scope_beside", "EMPTY_CORPUS_NOTE",
]

#: Recorded on every row of a pass that analysed nothing. Phrased as a verdict
#: because that is the distinction the reader keeps losing: a detector that saw
#: no files decided *nothing*, and must not be read as having found nothing.
EMPTY_CORPUS_NOTE = (
    "analysed 0 in-scope Solidity files. This result is UNDECIDED, not clean. "
    "No source was enumerated under this repo root (no src/ or contracts/ dir, "
    "and no nested project root found). Point the tool at the directory that "
    "holds the contracts, or record the gap explicitly."
)


def annotate_source_coverage(
    runs: list[dict], repo: Path | None, sources_analysed: int | None = None,
) -> list[dict]:
    """Stamp corpus size onto *runs*, and fail loudly when the corpus was empty.

    ``StaticAnalysisRun`` has carried ``analysedTargets`` / ``coverageLimitation``
    since #3280, but the source-level folds never populated them — so a pass over
    an empty corpus emitted ``status: "ok"``, ``findings: []``, ``degraded: false``,
    which is byte-identical to a clean run over the whole target. That is how a
    container repo root (see ``fork_delta.source_roots``) produced a 60-detector
    "clean" triage while hiding 255 findings.

    Populating the count is the general defence: any future enumeration bug shows
    up as ``analysedTargets: 0`` rather than as a pass. (#3341)
    """
    if repo is None and sources_analysed is None:
        return runs
    if sources_analysed is None:
        from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

        sources_analysed = len(iter_source_paths(Path(repo)))  # type: ignore[arg-type]
    for run in runs:
        run["analysedTargets"] = sources_analysed
        run["totalTargets"] = sources_analysed
        if sources_analysed == 0:
            # `error`, not `ok`: downstream triage and `validate` both treat a
            # non-ok row as something a human must look at, which is exactly the
            # handling an undecided pass needs.
            run["status"] = "error"
            if not run.get("error"):
                run["error"] = "no in-scope Solidity enumerated"
            if not run.get("coverageLimitation"):
                run["coverageLimitation"] = EMPTY_CORPUS_NOTE
    return runs


def _tool_of(run: Any) -> str:
    """The ``tool`` key of a run, whether it is a dict or a dataclass-ish object."""
    if isinstance(run, dict):
        return str(run.get("tool") or "")
    return str(getattr(run, "tool", "") or "")


def merge_runs(
    existing: list[dict] | None, incoming: list[dict] | None,
) -> list[dict]:
    """Return *existing* with *incoming* folded in, replacing rows by ``tool``.

    A tool already present keeps its position and gets the new row's contents; a
    tool not present is appended in *incoming* order. Rows in *existing* that
    *incoming* does not mention survive untouched — that is what stops one
    producer from erasing another's coverage.

    An incoming row with a blank ``tool`` cannot be keyed, so it is appended
    rather than dropped: losing a finding is worse than an unkeyed duplicate.
    """
    # Collapse duplicates already present in *existing* as well. An artefact
    # written before this helper existed can carry several rows for one tool (the
    # append-only fold stacked them), and keying only the first occurrence would
    # leave the stale copies in place to be double-counted forever. The last
    # occurrence wins — it is the most recent run — but it takes the earliest
    # position so the artefact's row order stays stable across merges.
    merged: list[dict] = []
    index: dict[str, int] = {}
    for run in existing or []:
        row = dict(run)
        tool = _tool_of(row)
        if tool and tool in index:
            merged[index[tool]] = row
            continue
        if tool:
            index[tool] = len(merged)
        merged.append(row)

    for run in incoming or []:
        row = dict(run)
        tool = _tool_of(row)
        if tool and tool in index:
            merged[index[tool]] = row
        else:
            if tool:
                index[tool] = len(merged)
            merged.append(row)
    return merged


def scope_beside(artifact: Path | str) -> dict:
    """The engagement's ``scope.json``, read from *artifact*'s output root.

    The scope filter runs where every producer passes through — the artefact
    write — and the repo root is not in hand there, but the output root is: an
    artefact at ``<out>/p3_automated_triage/static-analysis.json`` sits two
    levels under it. Reading the scope here is what lets an explicit ``inScope``
    entry outrank the directory-name guess at the one place the guess is
    applied. Never raises: a missing or malformed scope.json degrades to the
    heuristic, which is the behaviour before #3514.
    """
    path = Path(artifact)
    for root in (path.parent.parent, path.parent):
        candidate = root / "p0_scoping" / "scope.json"
        try:
            data = json.loads(candidate.read_text(encoding="utf-8", errors="replace"))
        except (OSError, ValueError):
            continue
        if isinstance(data, dict):
            return data
    return {}


def merge_into(
    existing: dict | None, incoming: dict, scope: dict | None = None,
    *, jev_scope: dict | None = None,
) -> dict:
    """Fold an *incoming* static-analysis doc into *existing*, preserving coverage.

    ``runs`` merges by tool via :func:`merge_runs`. Every other key is taken from
    *incoming* when it carries a truthy value, so a producer that computed a
    field (``notes``, ``reentrancyLockScope``) updates it while a producer that
    left it empty does not blank out what another one found.

    ``degraded`` is the exception and is OR-ed: the artefact is degraded if *any*
    contributing producer degraded, because a later clean producer does not
    restore the coverage an earlier failed one lost.
    """
    if not existing:
        return recompute_degraded_tools(
            drop_out_of_scope_findings(dict(incoming), scope, jev_scope=jev_scope))
    out = dict(existing)
    out["runs"] = merge_runs(existing.get("runs"), incoming.get("runs"))
    for key, value in incoming.items():
        if key in ("runs", "degraded", "degradedTools"):
            continue
        if value or key not in out:
            out[key] = value
    out["degraded"] = bool(existing.get("degraded")) or bool(incoming.get("degraded"))
    # Scope first, then the summary: a tool whose findings were ALL out of scope
    # must not still look like it contributed. Applied at the merge as well as
    # at the write, so an in-memory consumer sees the same set. Idempotent.
    # (#3478, #3479, #3480)
    return recompute_degraded_tools(
        drop_out_of_scope_findings(out, scope, jev_scope=jev_scope))


#: Source suffixes whose files the typed model is asked about (3.3). An
#: artefact anchor (`audit-output/.../intake.json`) is never target code to
#: judge; the path rule's carve-out for it stands.
_JEV_SCOPE_SUFFIXES = (".sol", ".vy", ".rs", ".cairo", ".move", ".fe", ".huff", ".yul")


def jev_scope_beside(path: Path | str, data: dict, repo: Path | None = None) -> dict | None:
    """Per-file "is this audited target code?" answers for *data*'s findings.

    The imperative shell of Jev 3.3. Shares 0.2 / 1.1: each file is asked with
    :func:`audit_core.jev_questions.in_scope_file_request`, the identical request
    p0 and p1 make, so the answer is one cached decision with several
    consumers. ``None`` without TYPESAFE_API_KEY (no request, no change), else
    ``{finding file: {"probability", "jevDecisionId"}}``. (#3748)
    """
    from audit_core import jev

    if not jev.enabled() or not isinstance(data, dict):
        return None
    from audit_core.jev_questions import in_scope_file_request
    from audit_core.phases.p3_automated_triage import jev_triage as jt

    p = Path(path)
    repo = jt.resolve_repo(repo, p.parent)
    files = sorted({
        str(f.get("file") or "") for r in (data.get("runs") or []) if isinstance(r, dict)
        for f in (r.get("findings") or []) if isinstance(f, dict)
    } - {""})
    files = [f for f in files if f.lower().endswith(_JEV_SCOPE_SUFFIXES)]
    reqs, keep = [], []
    for f in files:
        state, qs = in_scope_file_request(repo, jt.rel_path(repo, f))
        if state.get("skippedReason"):
            continue
        reqs.append((state, qs, f"{jt.P3_DIR}/static-analysis.json#outOfScopeJev[{f}]"))
        keep.append(f)
    out: dict[str, dict] = {}
    with jev.session(jt.jev_root(p.parent), phase=jt.PHASE) as js:
        for f, res in zip(keep, jt.ask_file_groups(js, reqs)):
            ans = res.get("inScope") if res.ok else None
            if ans is not None:
                out[f] = {"probability": float(ans.probability or 0.0),
                          "jevDecisionId": ans.decisionId}
    return out or None


def drop_out_of_scope_findings(
    data: dict, scope: dict | None = None, *, jev_scope: dict | None = None,
) -> dict:
    """Remove findings about code that is not the target. (#3478, #3479)

    Applied to the assembled artefact rather than to each analyzer, because the
    analyzers are the problem: each wrapped external carries its own filtering
    -- or none -- with different holes. slither filtered the
    mocks but not `node_modules` (185 findings); aderyn filtered nothing (60 in
    `contracts/mocks/`); semgrep filtered nothing (70 in `lib/forge-std`);
    `custom_pattern_matching` re-scanned p1's own flattened copies under
    `audit-output/` (708). Together, 34% of one run's raw findings were about
    code not under audit.

    The count is recorded, not merely dropped: "we scanned only the target" is
    then a checkable claim rather than an assumption, and a future analyzer that
    reintroduces a leak shows up as a number rather than as silence.

    This used to say the 64 native `*_scan` detectors "route through
    `sol_scope` and were exactly clean". They did not route through it at all
    (`fork_delta.gather_sources`, no scope), and the claim is why nobody
    checked: on the reported run they contributed 67 of 174 findings (38%)
    about excluded contracts while this counter read 0 -- because the
    engagement's own outOfScope entries were annotated, and the filter tested
    the whole annotated string as a substring of the path. Both are fixed in
    `sol_scope`; the claim is corrected here rather than deleted. (#3723)

    *scope* lets an explicit ``inScope`` entry win over the directory-name
    guess. Without it this dropped 85 in-scope findings as "test" on a project
    whose audited contracts live under `test/`, while retaining 863 on the
    generated tree the same scope.json lists as `outOfScope`. (#3514)

    *jev_scope* (from :func:`jev_scope_beside`) is the per-file "is this
    audited target code?" probability. Where it has an answer, a finding is
    dropped exactly when that probability is under the bench threshold, and
    the path rule's verdict is recorded beside it in ``outOfScopeJev``; files
    it did not answer keep the path rule. (Jev 3.3, #3748)
    """
    from audit_core.phases.p3_automated_triage.jev_triage import SCOPE_THRESHOLD
    from audit_core.sol_scope import out_of_scope_finding

    dropped = 0
    reasons: dict[str, int] = {}
    jev_rows: dict[str, dict] = {}
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        kept = []
        for finding in run.get("findings") or []:
            reason = (
                out_of_scope_finding(finding.get("file", ""), scope)
                if isinstance(finding, dict) else ""
            )
            ans = (jev_scope or {}).get(finding.get("file", "")) \
                if isinstance(finding, dict) else None
            if ans is not None:
                heuristic = reason
                drop = float(ans["probability"]) < SCOPE_THRESHOLD
                reason = "jev: not audited target code" if drop else ""
                jev_rows[finding.get("file", "")] = {
                    "decision": "drop" if drop else "keep",
                    "heuristicValue": heuristic or "keep",
                    "jevDecisionId": ans["jevDecisionId"],
                    "jevProbability": round(float(ans["probability"]), 4),
                }
            if reason:
                dropped += 1
                reasons[reason] = reasons.get(reason, 0) + 1
                continue
            kept.append(finding)
        run["findings"] = kept
    # ACCUMULATED, not assigned. This is idempotent for the findings — a second
    # application sees an already-cleaned artefact and drops nothing — and
    # plain assignment made it destructive for the counters: that second call
    # wrote 0 over the real count. Every detector that folds into
    # static-analysis.json re-enters `merge_static_analysis`, so on a 103-run
    # phase the recorded number was whatever the LAST fold happened to drop,
    # which is 0 by construction on essentially every real run. The field's
    # whole purpose is that "we scanned only the target" be a CHECKABLE claim,
    # and it was reporting silence on a run that dropped 128. (#3652)
    data["outOfScopeFindingsDropped"] = (
        _as_count(data.get("outOfScopeFindingsDropped")) + dropped)
    merged = dict(data.get("outOfScopeDropReasons") or {}) \
        if isinstance(data.get("outOfScopeDropReasons"), dict) else {}
    for key, count in reasons.items():
        merged[key] = _as_count(merged.get(key)) + count
    data["outOfScopeDropReasons"] = dict(sorted(merged.items()))
    if jev_rows:
        # Only when the model answered: a no-key write carries no new key.
        prev = data.get("outOfScopeJev") if isinstance(data.get("outOfScopeJev"), dict) else {}
        data["outOfScopeJev"] = dict(sorted({**prev, **jev_rows}.items()))
    return data


def _as_count(value: object) -> int:
    """*value* as a non-negative count, tolerating a malformed artefact."""
    return value if isinstance(value, int) and value >= 0 else 0


def recompute_degraded_tools(data: dict) -> dict:
    """Re-derive ``degradedTools`` from the FINAL merged ``runs``. (#3480)

    ``degradedTools`` is the field a reader consults to learn what broke, and it
    was written once by ``standard_static_analyzers`` over its own runs.
    ``mythril_analysis``, ``smtcheck`` and the 64 ``*_scan`` producers merge
    their rows in afterwards, so a tool that errored *after* that write appeared
    only as one ``status: "error"`` row among 103 in ``runs[]``. On the reported
    run the field listed 1 of the 3 tools that errored -- and a partial answer to
    "what should I distrust" is worse than none, because it looks authoritative:
    believing it meant treating mythril's and SMTChecker's zeros as coverage.

    Derived rather than written, so no producer can be the one that forgets.
    ``error`` and ``skipped`` are both kept and stay distinguishable by their
    ``status``: an absent binary is a different thing from a crash, and only the
    crash makes coverage UNKNOWN. ``coverageUnknownTools`` counts the crashes
    alone, so a phase reconciliation can assert on it.
    """
    rows = [r for r in (data.get("runs") or []) if isinstance(r, dict)]
    degraded_rows = [r for r in rows if str(r.get("status") or "ok") != "ok"]
    data["degradedTools"] = [
        {
            "tool": str(r.get("tool") or ""),
            "status": str(r.get("status") or ""),
            "returnCode": int(r.get("returnCode") or 0),
            "findings": len(r.get("findings") or []),
            "reason": str(r.get("skippedReason") or r.get("error") or "").strip(),
        }
        for r in degraded_rows
    ]
    data["coverageUnknownTools"] = sum(
        1 for r in degraded_rows if str(r.get("status") or "") == "error"
    )
    return data


def annotate_changed_runs(
    before: list[dict], after: list[dict], repo: Path | None,
) -> list[dict]:
    """Coverage-stamp only the rows a producer just added or replaced.

    The 69 per-detector modules each carry their own ``fold_into_static_analysis``
    with the tool name inlined, so there is no single fold to thread *repo*
    through. Diffing the runs array around the call identifies this producer's
    rows without touching all 69 — and leaves rows folded from a *different* repo
    root (a container's sub-projects, merged into one artefact) with the corpus
    size they were actually produced with. (#3341)
    """
    unchanged = {id(r): r for r in before}
    seen_before = [r for r in before if isinstance(r, dict)]
    changed = [
        r for r in after
        if isinstance(r, dict) and id(r) not in unchanged and r not in seen_before
    ]
    annotate_source_coverage(changed, repo)
    return after


def stamp_coverage_limitation(
    runs: list[dict], tool: str, limitation: str,
) -> list[dict]:
    """Record *limitation* on the rows *tool* produced. (#3419)

    A detector that excludes part of the target by construction has to say so in
    the field consumers read. `pause_coverage_scan` is the case that prompted
    this: it reported `0` for a contract with no pause mechanism identically to
    one that pauses everything it should, and the more dangerous case read as
    the safe one.
    """
    if not limitation:
        return runs
    out: list[dict] = []
    for run in runs:
        if isinstance(run, dict) and run.get("tool") == tool and not run.get(
            "coverageLimitation"
        ):
            run = {**run, "coverageLimitation": limitation}
        out.append(run)
    return out
