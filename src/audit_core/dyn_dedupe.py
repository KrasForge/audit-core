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
    "annotate_merge_hints", "dedupe_dynamic_results", "merge_hint_pairs",
    "record_undecided", "UNDECIDED_RESULT",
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


#: Pairs asked about per bucket. Provisional: the hint exists for the handful of
#: rows two tools reported for one property, not for a campaign's whole log.
MAX_MERGE_HINT_PAIRS = 100

#: The buckets a "same observation?" hint is asked for (#3767).
_HINT_BUCKETS = ("violations", "testRuns")


def merge_hint_pairs(data: dict) -> list[tuple[str, int, int]]:
    """``(bucket, i, j)`` rows that share ``property`` but not their key. Pure.

    These are exactly the rows :func:`dedupe_dynamic_results` keeps apart and a
    reader would suspect are one observation: the same violation reported by
    two tools, or with a differently formatted counterexample.
    """
    out: list[tuple[str, int, int]] = []
    for bucket in _HINT_BUCKETS:
        rows = data.get(bucket)
        if not isinstance(rows, list):
            continue
        by_prop: dict[str, list[int]] = {}
        for i, row in enumerate(rows):
            if isinstance(row, dict) and str(row.get("property") or ""):
                by_prop.setdefault(str(row["property"]), []).append(i)
        pairs = [
            (bucket, a, b)
            for idx in by_prop.values()
            for n, a in enumerate(idx) for b in idx[n + 1:]
            if _row_key(rows[a], _KEYS[bucket]) != _row_key(rows[b], _KEYS[bucket])
        ]
        out.extend(pairs[:MAX_MERGE_HINT_PAIRS])
    return out


def annotate_merge_hints(data: dict, *, output_dir: Any = None) -> str:
    """Stamp a "same observation?" hint on candidate row pairs. Shell. (#3767)

    The exact-key collapse above stays the only thing that removes a row: two
    tools' reports of one break, formatted differently, stay two rows. One Noul
    per :func:`merge_hint_pairs` pair, with both rows in state, lands as a
    ``mergeHint`` entry (the other row, the probability, the decision id) on
    both rows, for the agent to act on. Returns the skip reason when the model
    did not run, and then no row changes.
    """
    from audit_core.phases.p5_dynamic_analysis import jev_dynamic as jd

    pairs = merge_hint_pairs(data)
    if not pairs:
        return ""

    def _plain(row: dict) -> dict:
        return {k: v for k, v in row.items() if k not in ("jev", "mergeHint")}

    with jd.session(output_dir) as js:
        if not js.enabled:
            return js.skippedReason
        results = js.ask_many(
            [({"a": _plain(data[b][i]), "b": _plain(data[b][j])},
              {"sameObservation": jd.SAME_OBSERVATION}) for b, i, j in pairs],
            consumers=[f"p5_dynamic_analysis/test-results.json#{b}[{i}]~[{j}].mergeHint"
                       for b, i, j in pairs])
    for (bucket, i, j), res in zip(pairs, results, strict=True):
        ans = res.get("sameObservation")
        if ans is None:
            continue
        prov = jd.stamp(ans)
        for mine, other in ((i, j), (j, i)):
            row = data[bucket][mine]
            row["mergeHint"] = [*(row.get("mergeHint") or []),
                                {"with": f"{bucket}[{other}]", **prov}]
    return ""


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
