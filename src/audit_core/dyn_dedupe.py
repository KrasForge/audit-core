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

__all__ = [
    "dedupe_dynamic_results", "record_undecided", "same_observation_hints",
    "UNDECIDED_RESULT",
]

#: The `result` a run row carries when its tool decided no property. Distinct
#: from `pass`/`fail` on purpose: "nothing was decided" is a third outcome, and
#: collapsing it into either is the whole bug. (#3528, #3529)
UNDECIDED_RESULT = "undecided"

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


#: Pairs asked about per property. A property every tool reported is the case
#: worth hinting; a hundred rows for one property is a campaign log, and
#: pairing all of them would spend requests on the least useful pairs.
_MAX_PAIRS_PER_PROPERTY = 10

_SAME_OBSERVATION = (
    "Two dynamic-analysis rows below name the same property but differ in "
    "tool, method, target or counterexample formatting. Do they report the "
    "same observation: the same property failing (or holding) for the same "
    "reason, so that one row restates the other?")


def same_observation_hints(data: dict, *, output_dir: Any = None) -> dict:
    """Mark rows that probably restate each other, in place. A merge HINT. (#3767)

    :func:`dedupe_dynamic_results` collapses only exact identity, so the same
    violation from forge and from Halmos stays two rows. For each pair in one
    bucket that shares ``property`` and survived the exact collapse, one
    "same observation?" Noul. The answer lands on BOTH rows as a ``mergeHint``
    entry under ``jev``; no row is merged or removed by it, which keeps the
    exact collapse the only thing that ever drops a row. Off: returns *data*
    untouched without building a single pair.
    """
    from audit_core import jev
    from audit_core.jev import Noul

    if not jev.enabled():
        return data
    question = {"sameObservation": Noul(
        _SAME_OBSERVATION, true="one observation reported twice",
        false="two different observations")}
    pairs: list[tuple[str, int, int]] = []
    for list_key in ("violations", "testRuns"):
        rows = data.get(list_key)
        if not isinstance(rows, list):
            continue
        by_prop: dict[str, list[int]] = {}
        for i, row in enumerate(rows):
            if isinstance(row, dict) and str(row.get("property") or "").strip():
                by_prop.setdefault(str(row["property"]).strip(), []).append(i)
        for idx in by_prop.values():
            n = 0
            for a_pos, i in enumerate(idx):
                for j in idx[a_pos + 1:]:
                    if n >= _MAX_PAIRS_PER_PROPERTY:
                        break
                    pairs.append((list_key, i, j))
                    n += 1
    if not pairs:
        return data

    def _plain(row: dict) -> dict:
        return {k: v for k, v in row.items() if k != "jev"}

    results = jev.ask_many(
        [({"a": _plain(data[k][i]), "b": _plain(data[k][j])}, question,
          f"p5_dynamic_analysis/test-results.json#{k}[{i}]~[{j}]")
         for k, i, j in pairs],
        output_dir=output_dir, phase="p5")
    for (k, i, j), res in zip(pairs, results, strict=True):
        a = res.get("sameObservation") if res else None
        if a is None:
            continue
        for here, other in ((i, j), (j, i)):
            row = data[k][here]
            rec = dict(row.get("jev") or {})
            hints = list(rec.get("mergeHint") or [])
            hints.append(a.record(withIndex=other, state=jev.noul_state(a)))
            rec["mergeHint"] = hints
            row["jev"] = rec
    return data


def record_undecided(
    data: dict, tool: str, reason: str, lane: str = "formal",
) -> dict:
    """Record that *tool* ran and decided nothing. (#3528, #3529)

    `test-results.json` is the artifact that represents the phase's results, and
    a tool that produced no row left no trace in it at all: three formal-family
    tools returned `degraded: false` while the artifact contained zero
    occurrences of `halmos`, `certora` or `scribble`. An auditor reading the
    artifact saw a phase where the formal family contributed nothing; an auditor
    reading the tool returns saw three successes. Neither could tell that no
    property was decided.

    `incentive_sim` was the same shape from the other direction: `testRuns: 0,
    violations: 0, provenProperties: 0, notes: "", degraded: false` — precisely
    the output the p5 skill says must never be read as clean, marked undegraded
    so nothing downstream flags it.

    So: one named row per tool that decided nothing, and `degraded` set. Zero
    runs is by definition a degraded result.

    *lane* becomes the row's ``method`` and must be one of the test-results
    schema's methods (``unit``, ``fork``, ``invariant-fuzz``, ``stateful-fuzz``,
    ``differential``, ``formal``, ``adversarial``) — an off-schema value would
    make the row that exists to be *readable* fail validation.
    """
    data.setdefault("testRuns", [])
    if isinstance(data["testRuns"], list):
        data["testRuns"].append({
            "method": lane or "formal",
            "tool": tool,
            "target": "",
            "property": "",
            "result": UNDECIDED_RESULT,
            "counterexample": "",
            "notes": f"[lane: {lane or tool}] decided NO property. {reason}",
        })
    data["degraded"] = True
    # Per-tool, so no single string can be read as the caller's own. The flat
    # `skippedReason` this replaces was an ad-hoc key on a document eleven
    # producers share, and every folding tool returns that merged document.
    # (#3597)
    lanes = data.get("undecidedLanes")
    if not isinstance(lanes, list):
        lanes = []
    row = {"tool": tool, "lane": lane or tool, "reason": reason}
    if not any(
        isinstance(x, dict) and x.get("tool") == tool and x.get("reason") == reason
        for x in lanes
    ):
        lanes.append(row)
    data["undecidedLanes"] = lanes
    # Kept for readers that still look for it, but scoped to THIS tool rather
    # than accumulated across every producer that touched the file.
    data["skippedReason"] = "; ".join(
        f"{x.get('tool')}: {x.get('reason')}"
        for x in lanes if isinstance(x, dict)
    )
    return dedupe_dynamic_results(data)
