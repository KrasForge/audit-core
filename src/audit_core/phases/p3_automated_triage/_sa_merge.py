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

from typing import Any

__all__ = ["merge_runs", "merge_into"]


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


def merge_into(existing: dict | None, incoming: dict) -> dict:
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
        return dict(incoming)
    out = dict(existing)
    out["runs"] = merge_runs(existing.get("runs"), incoming.get("runs"))
    for key, value in incoming.items():
        if key in ("runs", "degraded"):
            continue
        if value or key not in out:
            out[key] = value
    out["degraded"] = bool(existing.get("degraded")) or bool(incoming.get("degraded"))
    return out
