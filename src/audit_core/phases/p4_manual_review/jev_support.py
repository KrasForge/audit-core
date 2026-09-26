"""Shared plumbing for the Phase 4 typed-decision (Jev) consumers. (#3716)

Every Phase 4 consumer of :mod:`audit_core.jev` needs the same few things, and
each is a place a consumer could quietly break the contract of
``docs/jev-integration.md`` §2:

* **the audit-output root.** The p4 ``run_*`` shells are handed the phase
  directory (``…/p4_manual_review``), but ``jev-decisions.json`` and the cache
  live at the root, beside every other phase's decisions. A session opened on
  the phase directory would split the record in two and break the cross-phase
  cache that makes a shared question (2.16 / 4.16, 2.30 / 4.21) one decision.
* **one provenance shape.** A model answer that fed a field is recorded as
  ``row["jev"][<field>] = {jevDecisionId, jevProbability, jevConfidence,
  heuristicValue}`` beside the field, so the heuristic it replaced (or kept) is
  never lost and ``validate`` resolves every id. The same shape the Phase 2
  consumers use, so a reader learns it once.
* **no change without a model.** Every helper here only ever ADDS keys, and
  only when an answer exists. With ``TYPESAFE_API_KEY`` unset no helper is
  reached, so the artefact is byte-identical to what it was before Jev.

Nothing here asks a question; the consumers do, inside their shells.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from audit_core.jev import JevAnswer

_NO_HEURISTIC = object()


def output_root(output_dir: Path | str | None) -> Path | None:
    """The audit-output root for a phase directory (or the root itself)."""
    if output_dir is None:
        return None
    p = Path(output_dir)
    return p.parent if re.match(r"p\d+[a-z]?_", p.name) else p


def stamp(answer: JevAnswer, heuristic: Any = _NO_HEURISTIC, **extra: Any) -> dict:
    """``answer.provenance()`` plus the heuristic value it sits beside."""
    out: dict[str, Any] = dict(answer.provenance())
    if heuristic is not _NO_HEURISTIC:
        out["heuristicValue"] = heuristic
    out.update(extra)
    return out


def land(row: dict, name: str, answer: JevAnswer, value: Any, *, applied: bool,
         heuristic: Any = _NO_HEURISTIC) -> None:
    """Record *answer* under ``row["jev"][name]``; write *value* only if *applied*.

    The heuristic defaults to ``row[name]`` as it stands before the write, so
    the value the model replaced is always kept beside it. An answer that did
    not clear its threshold is still recorded (it is on the record in
    ``jev-decisions.json`` either way) with ``applied: false``, which is what
    lets a bench sweep re-read it at another threshold.
    """
    h = row.get(name) if heuristic is _NO_HEURISTIC else heuristic
    row.setdefault("jev", {})[name] = stamp(answer, h, value=value, applied=bool(applied))
    if applied:
        row[name] = value


def tri_state(answer: JevAnswer, threshold: float) -> bool | None:
    """A Noul read at *threshold*: ``True`` / ``False`` / ``None`` (undecided).

    ``True`` at or above *threshold*, ``False`` at or below ``1 - threshold``,
    ``None`` between them. A caller that overrides a heuristic boolean does so
    only on a decided answer, so an unsure model never flips a label. (§2.4)
    """
    p = float(answer.value)
    if p >= threshold:
        return True
    if p <= 1.0 - threshold:
        return False
    return None


def askable(state: Any) -> bool:
    """A state carrying a ``skippedReason`` is not asked about (jev_questions)."""
    return isinstance(state, dict) and not state.get("skippedReason")


def record_skips(result: dict, reasons: list[str]) -> None:
    """Put the distinct per-item skip reasons on the artefact, when there are any.

    Called only on the path where the model was enabled, so a no-key run never
    gains the key. The reader needs to tell "the model ran and agreed with the
    heuristic" apart from "the model never saw this item".
    """
    uniq = sorted({r for r in reasons if r})
    if uniq:
        result["jevSkippedReasons"] = uniq


def level_label(answer: JevAnswer, levels: tuple[str, ...] | list[str]) -> str:
    """A Score answer read as its most probable rung's label."""
    idx = answer.level()
    idx = max(0, min(idx, len(levels) - 1))
    return str(levels[idx])


__all__ = ["askable", "land", "level_label", "output_root", "record_skips", "stamp",
           "tri_state"]
