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

**A survivor used to be indistinguishable from a fresh row.** That preservation
rule is right and is unchanged, but it had no notion of a row going stale: a
tool that ran at 21:59 and was absent from the 23:12 pass kept its 21:59 row, in
place, ``status: "ok"``, old findings, and nothing anywhere saying the current
pass did not produce it. Measured: a ``standard_static_analyzers`` pass launched
under a PATH missing ``~/.local/bin`` / ``~/.cargo/bin`` / ``~/go/bin`` found 8
of its 10 analyzers absent, ran 2, exited 0 — and the merged artefact carried
``degraded: false`` with full slither (194), aderyn (197) and wake (50) rows,
70-90 minutes stale. It was caught only because someone noticed two of the
totals were numerically identical to a previous artefact.

So the merge now stamps what it did *not* refresh. :func:`merge_runs` gained
``producer`` (provenance onto the incoming rows) and ``mark_carried_forward``
(``carriedForward`` plus a ``coverageLimitation`` onto the survivors);
:func:`merge_into`, the pass-level entry point, turns both on. An incoming
``skipped`` row does not overwrite an existing ``ok`` one either — a pass that
could not find the binary must not delete findings an earlier pass really
produced — it marks that row carried-forward and records the skip reason on it.
(#3742)
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

__all__ = [
    "merge_runs", "merge_into", "annotate_source_coverage",
    "annotate_changed_runs", "scope_beside", "EMPTY_CORPUS_NOTE",
    "CARRIED_FORWARD_PREFIX",
]

#: Marks a ``coverageLimitation`` this module wrote onto a survivor. Used as a
#: sentinel as well as a label: re-merging must not stack a second copy of the
#: note, so the previous one is stripped by this prefix and rebuilt.
CARRIED_FORWARD_PREFIX = "CARRIED FORWARD:"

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


def _now_iso() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def _carried_forward_note(row: dict, producer: str, reason: str) -> str:
    """One line saying this row is a survivor, who made it, and when.

    Deterministic in *row*, so re-stamping an already-stamped row rebuilds the
    identical string and the merge stays idempotent.
    """
    by = str(row.get("producedBy") or "").strip() or "an earlier pass"
    at = str(row.get("producedAt") or "").strip() or "an unrecorded time"
    who = f" ({producer})" if producer else ""
    tail = " " + " ".join(reason.split()) if reason.strip() else ""
    return (
        f"{CARRIED_FORWARD_PREFIX} row produced by {by} at {at}. The pass that "
        f"most recently wrote this artefact{who} did not re-run "
        f"{str(row.get('tool') or 'this tool')}, so these findings are NOT a "
        f"result of that pass and may be stale.{tail}"
    )


def _mark_carried_forward(row: dict, producer: str, reason: str = "") -> dict:
    """*row*, stamped as a survivor of the merge rather than a fresh result."""
    out = dict(row)
    out["carriedForward"] = True
    note = _carried_forward_note(out, producer, reason)
    # Keep whatever the producing pass said about its own coverage ("8 of 16
    # roots compiled"): that is still true of the run this row records. Only a
    # previous copy of *our* note is dropped, so repeated merges do not stack.
    kept = "\n".join(
        line for line in str(out.get("coverageLimitation") or "").splitlines()
        if not line.startswith(CARRIED_FORWARD_PREFIX)
    ).strip()
    out["coverageLimitation"] = note + (f"\n{kept}" if kept else "")
    return out


def merge_runs(
    existing: list[dict] | None,
    incoming: list[dict] | None,
    *,
    producer: str = "",
    now: str = "",
    mark_carried_forward: bool = False,
) -> list[dict]:
    """Return *existing* with *incoming* folded in, replacing rows by ``tool``.

    A tool already present keeps its position and gets the new row's contents; a
    tool not present is appended in *incoming* order. Rows in *existing* that
    *incoming* does not mention survive untouched — that is what stops one
    producer from erasing another's coverage.

    An incoming row with a blank ``tool`` cannot be keyed, so it is appended
    rather than dropped: losing a finding is worse than an unkeyed duplicate.

    *producer* names the pass supplying *incoming*; when given, its rows are
    stamped with ``producedBy`` / ``producedAt`` so a later reader can date
    them. *mark_carried_forward* stamps the survivors — the rows this merge did
    not refresh — with ``carriedForward`` and a ``coverageLimitation`` saying
    so, which is what makes a survivor distinguishable from a fresh result
    (#3742). Both default off, so a per-detector fold that only wants
    replace-by-tool keeps the pre-#3742 behaviour byte for byte.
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

    stamped_at = now or (_now_iso() if producer else "")
    refreshed: set[int] = set()
    for run in incoming or []:
        row = dict(run)
        tool = _tool_of(row)
        if producer:
            # Never overwrite provenance a producer set itself — a row folded
            # in from another repo root, or replayed from a raw capture, knows
            # its own origin better than the merge does.
            if not str(row.get("producedBy") or ""):
                row["producedBy"] = producer
            if not str(row.get("producedAt") or ""):
                row["producedAt"] = stamped_at
        if mark_carried_forward:
            row["carriedForward"] = False
        if tool and tool in index:
            position = index[tool]
            # A pass that could not find the binary must not delete what an
            # earlier pass really produced: `skipped` means "did not run", so
            # overwriting an `ok` row with it destroys real coverage exactly
            # the way #3290 was raised about. Keep the old row, carry the skip
            # reason onto it, and let the carried-forward mark say the current
            # pass did not re-derive it. (#3742)
            prior = merged[position]
            if (
                mark_carried_forward
                and str(row.get("status") or "") == "skipped"
                and str(prior.get("status") or "ok") == "ok"
            ):
                merged[position] = _mark_carried_forward(
                    prior, producer,
                    str(row.get("skippedReason") or row.get("error") or ""))
                continue
            merged[position] = row
            refreshed.add(position)
        else:
            if tool:
                index[tool] = len(merged)
            refreshed.add(len(merged))
            merged.append(row)

    if mark_carried_forward:
        for position, row in enumerate(merged):
            if position in refreshed or row.get("carriedForward"):
                continue
            merged[position] = _mark_carried_forward(row, producer)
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
    *, producer: str = "", now: str = "",
) -> dict:
    """Fold an *incoming* static-analysis doc into *existing*, preserving coverage.

    ``runs`` merges by tool via :func:`merge_runs`. Every other key is taken from
    *incoming* when it carries a truthy value, so a producer that computed a
    field (``notes``, ``reentrancyLockScope``) updates it while a producer that
    left it empty does not blank out what another one found.

    ``degraded`` is the exception and is OR-ed: the artefact is degraded if *any*
    contributing producer degraded, because a later clean producer does not
    restore the coverage an earlier failed one lost.

    This is the *pass*-level merge — *incoming* is a whole doc from one
    producer, not a single detector's row — so it is where "the rows this pass
    did not refresh are survivors" is a meaningful statement, and it turns
    :func:`merge_runs`'s carried-forward marking on. *producer* names the pass
    so those rows can be dated. (#3742)
    """
    if not existing:
        return recompute_degraded_tools(drop_out_of_scope_findings(
            dict(incoming) if not producer else {
                **incoming,
                "runs": merge_runs(
                    [], incoming.get("runs"), producer=producer, now=now),
            },
            scope))
    out = dict(existing)
    out["runs"] = merge_runs(
        existing.get("runs"), incoming.get("runs"),
        producer=producer, now=now, mark_carried_forward=True)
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
    from audit_core.sol_scope import out_of_scope_finding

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
