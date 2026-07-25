"""Idempotent folding for ``test-results.json``.

Every Phase-5 tool exposes a ``fold_into_test_results(existing, result)`` that
``.extend()``s its rows onto the artefact's lists, and ``formal_verify._fold_all``
re-reads the artefact before each fold. Two consequences, both wrong:

- the checklist lists ``halmos_check`` **and** ``formal_verify`` as separate
  must-run items, and ``formal_verify`` runs halmos again — so following the
  phase's own completeness contract doubled every formal violation and proven
  property that p7/p8 read (#2254);
- re-running a tool while tuning invariants appended a fresh copy each time, so
  one symbolic counterexample was reported as three findings (#2295).

:func:`dedupe_dynamic_results` collapses the rows on their natural identity, so
folding the same run twice is a no-op. It is applied at the end of each
``fold_into_test_results``, which makes every fold idempotent regardless of who
calls it or how often.
"""

from __future__ import annotations

from typing import Any

#: Fields that identify a row. Two rows agreeing on all present fields are the
#: same observation, not two of them.
_KEYS: dict[str, tuple[str, ...]] = {
    "testRuns": (
        "method", "tool", "target", "property", "result", "counterexample",
    ),
    "violations": ("property", "method", "tool", "counterexample", "findingId"),
    "provenProperties": ("property", "tool", "scope"),
}


def _row_key(row: Any, fields: tuple[str, ...]) -> tuple:
    if not isinstance(row, dict):
        # Not a shape we understand: key on its repr so it is preserved but a
        # byte-identical duplicate still collapses.
        return ("__raw__", repr(row))
    return tuple(str(row.get(f, "")) for f in fields)


def dedupe_dynamic_results(data: dict) -> dict:
    """Collapse duplicate rows in a ``test-results.json`` dict, in place.

    Order-stable: the first occurrence of each row wins, so an earlier tool's
    entry is never displaced by a later re-fold of the same observation.
    """
    for list_key, fields in _KEYS.items():
        rows = data.get(list_key)
        if not isinstance(rows, list):
            continue
        seen: set[tuple] = set()
        kept: list[Any] = []
        for row in rows:
            key = _row_key(row, fields)
            if key in seen:
                continue
            seen.add(key)
            kept.append(row)
        data[list_key] = kept
    return data
