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


#: Source-level passes whose corpus is the target's ZK circuits
#: (``fork_delta.iter_circuit_paths``), not its Solidity. Counting Solidity files
#: for them stamped a circuit pass over a circuit-only repo as
#: "analysed 0 in-scope Solidity files … UNDECIDED", and one over a mixed repo as
#: having analysed however many contracts it never read. (#3705)
CIRCUIT_CORPUS_TOOLS: frozenset[str] = frozenset({"circom-scan"})

#: Recorded on a circuit pass's row when the target ships no circuit. Not
#: applicable rather than undecided: the enumerator ran and found nothing to
#: read, which is a fact about the target, not a gap in the run — and `skipped`
#: with a reason is how ``circomspect_analysis`` records the same situation.
NO_CIRCUIT_REASON = (
    "the target ships no in-scope ZK circuit source (*.circom); a circuit pass "
    "has nothing to read here. Not applicable, not clean.")


def _annotate_circuit_coverage(
    runs: list[dict], repo: Path | None, count: int | None = None,
) -> None:
    from audit_core.phases.p1_fingerprinting.fork_delta import iter_circuit_paths

    if count is None:
        if repo is None:
            return
        count = sum(1 for p in iter_circuit_paths(repo) if p.suffix == ".circom")
    for run in runs:
        run["analysedTargets"] = count
        run["totalTargets"] = count
        if count == 0 and not run.get("findings"):
            run["status"] = "skipped"
            if not run.get("skippedReason"):
                run["skippedReason"] = NO_CIRCUIT_REASON


def annotate_source_coverage(
    runs: list[dict], repo: Path | None, sources_analysed: int | None = None,
    circuits_analysed: int | None = None,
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

    The recount (no explicit count) re-enumerates the repo *without* the
    engagement scope, while ``scan_all`` scans the scope-filtered corpus. So a
    scope that excluded every file stamped ``status: ok, analysedTargets: N`` on
    passes that read nothing -- the exact clean-looking empty run this function
    exists to prevent -- and an ``inScope``-widened ``lib/`` file was scanned but
    not counted. A producer that knows what it read passes the count; a row
    already stamped with one is then left alone by a later recount (the MCP
    registrar's :func:`annotate_changed_runs`), rather than overwritten with the
    unscoped number.
    """
    if repo is None and sources_analysed is None and circuits_analysed is None:
        return runs
    circuit_runs = [r for r in runs if _tool_of(r) in CIRCUIT_CORPUS_TOOLS]
    if circuits_analysed is None:
        circuit_runs = [r for r in circuit_runs if not _stamped(r)]
    if circuit_runs:
        _annotate_circuit_coverage(
            circuit_runs, Path(repo) if repo is not None else None,
            circuits_analysed)
    runs_sol = [r for r in runs if _tool_of(r) not in CIRCUIT_CORPUS_TOOLS]
    if sources_analysed is None:
        runs_sol = [r for r in runs_sol if not _stamped(r)]
    if not runs_sol:
        return runs
    if sources_analysed is None:
        if repo is None:
            return runs
        from audit_core.phases.p1_fingerprinting.fork_delta import iter_source_paths

        sources_analysed = len(iter_source_paths(Path(repo)))
    for run in runs_sol:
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


def _stamped(run: Any) -> bool:
    """Whether *run* already carries a corpus count from the producer itself."""
    return isinstance(run, dict) and run.get("analysedTargets") is not None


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
            drop_out_of_scope_findings(dict(incoming), scope))
    out = dict(existing)
    out["runs"] = merge_runs(existing.get("runs"), incoming.get("runs"))
    for key, value in incoming.items():
        if key in ("runs", "degraded", "degradedTools"):
            continue
        if key == "jev" and isinstance(value, dict) and isinstance(out.get("jev"), dict):
            # Two producers' typed-model records (3.2's rule categories, 3.3's
            # scope answers) live side by side; a later producer adds its own
            # rather than replacing the other's. (#3740, #3748)
            block = dict(out["jev"])
            for sub, rows in value.items():
                prev = block.get(sub)
                block[sub] = {**prev, **rows} if isinstance(prev, dict) and \
                    isinstance(rows, dict) else rows
            out["jev"] = block
            continue
        if value or key not in out:
            out[key] = value
    out["degraded"] = bool(existing.get("degraded")) or bool(incoming.get("degraded"))
    # Scope first, then the summary: a tool whose findings were ALL out of scope
    # must not still look like it contributed. Applied at the merge as well as
    # at the write, so an in-memory consumer sees the same set. Idempotent.
    # (#3478, #3479, #3480)
    return recompute_degraded_tools(drop_out_of_scope_findings(out, scope))


def drop_out_of_scope_findings(data: dict, scope: dict | None = None) -> dict:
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
    """
    from audit_core import jev
    from audit_core.sol_scope import out_of_scope_finding

    # p0's per-file "is this audited target code?" answer (row 0.2) replaces
    # the directory-name guess, read from scope.json under the decision id p0
    # recorded. Only with the model on and an answer on record; otherwise this
    # loop is the one it was. (#3748)
    typed = jev.enabled() and bool((scope or {}).get("jev"))
    records: dict[str, dict] = {}
    dropped = 0
    reasons: dict[str, int] = {}
    for run in data.get("runs") or []:
        if not isinstance(run, dict):
            continue
        kept = []
        for finding in run.get("findings") or []:
            reason = (
                out_of_scope_finding(finding.get("file", ""), scope)
                if isinstance(finding, dict) else ""
            )
            if typed and isinstance(finding, dict):
                from audit_core.phases.p3_automated_triage.jev_p3 import scope_drop

                path = str(finding.get("file", "") or "")
                reason, rec = scope_drop(scope, path, reason)
                if rec is not None:
                    records[path] = rec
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
    if records:
        block = dict(data.get("jev") or {})
        block["inScope"] = {**dict(block.get("inScope") or {}), **records}
        data["jev"] = block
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
