"""Phase 1 consumers of the typed-decision model (Jev). (#3713)

Every function here runs only when :func:`audit_core.jev.enabled` is true; the
producers call them behind that gate, so a run without ``TYPESAFE_API_KEY``
takes exactly the code path it took before this module existed and writes the
same bytes. Each one follows the consumer pattern of
``docs/jev-integration.md`` §2.8:

* the heuristic runs first, unchanged, and its value is kept beside the answer
  as ``heuristicValue``;
* every question about one state goes in one request, recorded through
  :func:`audit_core.jev.ask` under the artifact field it feeds;
* a low-confidence answer lands as ``unknown`` and changes nothing, because
  "empty is not clean" holds for a model answer as much as for a regex;
* a probability is a ranking signal: it may fill a blank, reorder a queue,
  flag a row, or override a keyword guess when it clears the bar, and never
  drops a row, sets a status, or overrides a measurement.

The question wordings live here (or in :mod:`audit_core.jev_questions` when
another phase shares the answer), so a reviewer reads one file to see what
Phase 1 asks.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from audit_core import jev, jev_questions
from audit_core.jev import Choice, Noul, Score

PHASE = "p1"
FP = "p1_fingerprinting/fingerprint.json"


def _rel(repo: Path, f: Path) -> str:
    try:
        return str(f.relative_to(repo))
    except ValueError:
        return str(f)


def _named(rel: str, entries: Iterable[str]) -> bool:
    return any(e and e in rel for e in entries)


# ── 1.1 source / test / dependency per file (#3801) ─────────────────────────


def reclassify_sol_files(
    repo: Path,
    source_files: list[Path],
    test_files: list[Path],
    dep_files: list[Path],
    *,
    in_scope: list[str],
    out_scope: list[str],
    output_dir: Path | None,
) -> tuple[list[Path], list[Path], list[Path], dict, str]:
    """Move a ``test``-classified file the shared in-scope answer calls target code.

    The path-segment classifier put all 25 contracts of a project that keeps
    its audited code under ``test/`` into ``test_files`` and the fingerprint
    came back empty (#3499). The answer is row 0.2's, asked once and shared with
    p0 under one decision id (:mod:`audit_core.jev_questions`).

    Only the ``test`` bucket is reconsidered: a ``yes`` above the bar moves the
    file to source, a ``no`` leaves the path class standing, and a missing or
    low-confidence answer leaves it standing too but says so in the returned
    limitation, so an excluded file is never silently dropped on a guess.
    Vendored (``lib``/``node_modules``) files are not asked about: they are the
    one class a path decides soundly, and there can be thousands of them.
    A file scope.json names, in either direction, is never reclassified.

    Returns ``(source, test, dep, records, limitation)``.
    """
    asked = [f for f in [*source_files, *test_files]
             if not _named(_rel(repo, f), in_scope) and not _named(_rel(repo, f), out_scope)]
    answers = jev_questions.ask_file_facts(
        repo, [_rel(repo, f) for f in asked], output_dir=output_dir, phase=PHASE)
    records: dict[str, dict] = {}
    promoted: list[Path] = []
    unsure: list[str] = []
    test_set = set(test_files)
    for f in asked:
        rel = _rel(repo, f)
        heuristic = "test" if f in test_set else "source"
        a = answers.get(rel).get("inScope") if rel in answers else None
        if a is not None:
            records[rel] = a.record(heuristicValue=heuristic)
        if heuristic != "test":
            continue
        state = jev.noul_state(a)
        if state == "yes":
            promoted.append(f)
        elif state == "unknown":
            unsure.append(rel)
    keep = set(promoted)
    limitation = ""
    if unsure:
        shown = ", ".join(sorted(unsure)[:8]) + (" …" if len(unsure) > 8 else "")
        limitation = (
            f"{len(unsure)} file(s) the path classifier excluded as tests got no "
            f"confident in-scope answer from the typed model, so they stay "
            f"excluded on the path guess alone: {shown}. Confirm them in "
            f"scope.json inScope")
    return (
        source_files + promoted,
        [f for f in test_files if f not in keep],
        dep_files,
        records,
        limitation,
    )
